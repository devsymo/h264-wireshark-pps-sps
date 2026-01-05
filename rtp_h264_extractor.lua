--[[
 * rtp_h264_extractor.lua
 * wireshark plugin to extract h264 stream from RTP packets
 * Modified to include SPS/PPS detection and warnings
 * 
 * Copyright (C) 2015 Volvet Zhang <volvet2002@gmail.com>
 *
 * rtp_h264_extractor is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *]]

do
    local MAX_JITTER_SIZE = 50
    local h264_data = Field.new("h264")
    local rtp_seq = Field.new("rtp.seq")
	
    local function extract_h264_from_rtp()
        local function dump_filter(fd)
            local fh = "h264";
            if fd ~= nil and fd ~= "" then
                return string.format("%s and (%s)", fh, fd)
            else    
                return fh
            end
        end

        local h264_tap = Listener.new("ip", dump_filter(get_filter()))
        local text_window = TextWindow.new("h264 extractor")
        local filename = ""
        local seq_payload_table = { }
        local pass = 0
        local packet_count = 0
        local max_packet_count = 0
        local fu_info = nil
        local pre_seq = 0;
        
        -- SPS/PPS tracking variables
        local sps_found = false
        local pps_found = false
        local sps_count = 0
        local pps_count = 0
        local first_video_frame_found = false
        local sps_pps_in_stap = false
        local sps_before_pps = false
        local warnings = {}
		
        local function log(info)
            text_window:append(info)
            text_window:append("\n")
        end
        
        local function add_warning(warning)
            table.insert(warnings, warning)
            log("WARNING: " .. warning)
        end
        
        -- get_preference is only available since 3.5.0
        if get_preference then
            local fileopen_dir = get_preference("gui.fileopen.dir")
            if fileopen_dir == '' then
                log("Wireshark preference 'gui.fileopen.dir' is not set, aborting.")
                return
            end
            filename = fileopen_dir  .. "/" .. os.date("video_%Y%m%d-%H%M%S.264")
        else
            filename = "dump.264"
        end
        
        log("Dumping H264 stream to " .. filename)
        local fp = io.open(filename, "wb")
        if fp == nil then 
            log("Failed to open dump file '" .. filename .. "'")
            return
        end
        
        local function seq_compare(left, right)  
            if math.abs(right.key - left.key) < 1000 then  
                return left.key < right.key  
            else 
                return left.key > right.key  
            end  
        end  
        
        local function check_for_sps_pps(naltype)
            if naltype == 7 then
                -- SPS found
                if not sps_found then
                    log("*** SPS (NAL type 7) detected ***")
                    sps_found = true
                    if not pps_found then
                        sps_before_pps = true
                    end
                end
                sps_count = sps_count + 1
            elseif naltype == 8 then
                -- PPS found
                if not pps_found then
                    log("*** PPS (NAL type 8) detected ***")
                    pps_found = true
                end
                pps_count = pps_count + 1
            elseif naltype == 5 then
                -- IDR frame
                if not first_video_frame_found then
                    first_video_frame_found = true
                    log("*** First IDR frame (NAL type 5) detected ***")
                    if not sps_found or not pps_found then
                        add_warning("IDR frame found before SPS/PPS! Stream may not be decodable.")
                    end
                end
            elseif naltype >= 1 and naltype <= 4 then
                -- Non-IDR video frame
                if not first_video_frame_found then
                    first_video_frame_found = true
                    log("*** First video frame (NAL type " .. naltype .. ") detected ***")
                    if not sps_found or not pps_found then
                        add_warning("Video frame found before SPS/PPS! Stream may not be decodable.")
                    end
                end
            end
        end
        
        local function dump_single_nal(h264_payload)
            local naltype = bit.band(h264_payload:get_index(0), 0x1f)
            check_for_sps_pps(naltype)
            
            fp:write("\00\00\00\01")
            fp:write(h264_payload:tvb()():raw())
            fp:flush()
        end
        
        local function dump_fu_a(fu_info) 
            if fu_info.complete == true then 
                local naltype = bit.band(fu_info.nal_header, 0x1f)
                check_for_sps_pps(naltype)
                
                log("dump_fu_a (NAL type: " .. naltype .. ")")
                fp:write("\00\00\00\01")
                fp:write(string.char(fu_info.nal_header))
            
                for i, obj in ipairs(fu_info.payloads) do
                    fp:write(obj:tvb()():raw(2))
                end
                fp:flush()
            else
                log("Incomplete NAL from FUs, dropped")
            end
        end
        
        local function handle_fu_a(seq, h264_data)
            fu_indicator = h264_data:get_index(0)
            fu_header = h264_data:get_index(1)
            nal_header = bit.bor(bit.band(fu_indicator, 0xe0), bit.band(fu_header, 0x1f))
            
            if bit.band(fu_header, 0x80) ~= 0 then
                -- fu start flag found
                fu_info = { }
                fu_info.payloads = { }
                fu_info.seq = seq
                fu_info.complete = true
                fu_info.nal_header = nal_header
                
                table.insert(fu_info.payloads, h264_data)
                log("Fu start: seq = "..tostring(seq))
                return
            end
            
            if fu_info == nil then 
                log("Incomplete FU found: No start flag, dropped")
                return
            end
            
            if seq ~= (fu_info.seq + 1) % 65536 then
                log("Incomplete FU found:  fu_info.seq = "..tostring(fu_info.seq)..", input seq = "..tostring(seq))
                fu_info.complete = false;
                return
            end
            
            fu_info.seq = seq
            
            table.insert(fu_info.payloads, h264_data)
            
            if bit.band(fu_header, 0x40) ~= 0 then
                -- fu end flag found
                log("Fu stop: seq = "..tostring(seq))
                dump_fu_a(fu_info)
                fu_info = nil
            end 
        end
        
        local function handle_stap_a(h264_data)
            log("start dump stap nals")
            local has_sps_in_stap = false
            local has_pps_in_stap = false
            
            offset = 1  -- skip nal header of STAP-A
            repeat
                size = h264_data:tvb()(offset, 2):uint()
                offset = offset + 2
                local next_nal_type = bit.band(h264_data:get_index(offset), 0x1f)
                log("STAP-A has naltype = "..next_nal_type..", size = "..size)
                
                check_for_sps_pps(next_nal_type)
                
                if next_nal_type == 7 then
                    has_sps_in_stap = true
                elseif next_nal_type == 8 then
                    has_pps_in_stap = true
                end
                
                fp:write("\00\00\00\01")
                fp:write(h264_data:tvb()():raw(offset, size))
                offset = offset + size
            until offset >= h264_data:tvb():len()
            
            if has_sps_in_stap and has_pps_in_stap then
                sps_pps_in_stap = true
                log("*** SPS and PPS found together in STAP-A packet ***")
            end
            
            fp:flush()
            log("finish dump stap nals")
        end
		
        local function on_ordered_h264_payload(seq, h264_data)
            local naltype = bit.band(h264_data:get_index(0), 0x1f)
            if naltype > 0 and naltype < 24 then 
                -- Single NAL unit packet
                if fu_info ~= nil then
                    log("Incomplete FU found: No start flag, dropped")
                    fu_info = nil
                end
                dump_single_nal(h264_data)
            elseif naltype == 28 then
                -- FU-A
                handle_fu_a(seq, h264_data)
            elseif naltype == 24 then
                -- STAP-A
                if fu_info ~= nil then
                    log("Incomplete FU found: No start flag, dropped")
                    fu_info = nil
                end
                handle_stap_a(h264_data)
            else
                log("tap.packet: "..", Unsupported nal, naltype = "..tostring(naltype))				
            end 
        end
        
        local function on_jitter_buffer_output()
            table.sort(seq_payload_table, seq_compare)
            
            if #seq_payload_table > 0 then
                log("on_jitter_buffer_output:  seq = "..tostring(seq_payload_table[1].key)..", payload len = "..tostring(seq_payload_table[1].value:len()))
                on_ordered_h264_payload(seq_payload_table[1].key, seq_payload_table[1].value)
                table.remove(seq_payload_table, 1)
            end
        end
        
        local function jitter_buffer_finilize() 
            for i, obj in ipairs(seq_payload_table) do
                log("jitter_buffer_finilize:  seq = "..tostring(obj.key)..", payload len = "..tostring(obj.value:len()))
                on_ordered_h264_payload(obj.key, obj.value)
            end
        end
        
        local function print_sps_pps_summary()
            log("")
            log("========================================")
            log("SPS/PPS Detection Summary")
            log("========================================")
            log("SPS found: " .. tostring(sps_found) .. " (count: " .. sps_count .. ")")
            log("PPS found: " .. tostring(pps_found) .. " (count: " .. pps_count .. ")")
            log("SPS/PPS in STAP-A: " .. tostring(sps_pps_in_stap))
            log("SPS before PPS: " .. tostring(sps_before_pps))
            log("")
            
            -- Generate warnings
            if not sps_found then
                add_warning("NO SPS (Sequence Parameter Set) found in stream! Stream is likely not decodable.")
            end
            
            if not pps_found then
                add_warning("NO PPS (Picture Parameter Set) found in stream! Stream is likely not decodable.")
            end
            
            if sps_found and pps_found then
                log("✓ Both SPS and PPS present - stream should be decodable")
                
                if not sps_before_pps then
                    add_warning("PPS was received before SPS. This is unusual but may still work with some decoders.")
                end
                
                if sps_count > 1 then
                    log("NOTE: Multiple SPS NAL units detected (" .. sps_count .. "). This may indicate resolution changes or stream restarts.")
                end
                
                if pps_count > 1 then
                    log("NOTE: Multiple PPS NAL units detected (" .. pps_count .. "). This is normal for streams with multiple picture parameter sets.")
                end
            end
            
            if #warnings > 0 then
                log("")
                log("⚠ WARNINGS SUMMARY ⚠")
                for i, warning in ipairs(warnings) do
                    log(i .. ". " .. warning)
                end
            else
                log("✓ No critical warnings detected")
            end
            
            log("========================================")
        end
        
        local function on_h264_rtp_payload(seq, payload)
            local cur_seq = seq.value
            if packet_count == 0 then
                pre_seq = cur_seq
            else
                if cur_seq == pre_seq then
                    packet_count = packet_count + 1
                    return
                else
                    pre_seq = cur_seq
                end
            end

            packet_count = packet_count + 1

            table.insert(seq_payload_table, { key = tonumber(seq.value), value = payload.value })
            
            if #seq_payload_table > MAX_JITTER_SIZE then
                on_jitter_buffer_output()
            end
        end
        
        function h264_tap.packet(pinfo, tvb)
            local payloadTable = { h264_data() }
            local seqTable = { rtp_seq() }
            
            if (#payloadTable) < (#seqTable) then 
                log("ERROR: payloadTable size is "..tostring(#payloadTable)..", seqTable size is "..tostring(#seqTable))
                return
            end
            
            if pass == 0 then 
                for i, payload in ipairs(payloadTable) do
                    max_packet_count = max_packet_count + 1
                end
            else 
                for i, payload in ipairs(payloadTable) do
                    on_h264_rtp_payload(seqTable[1], payload)
                end
                
                if packet_count == max_packet_count then
                    jitter_buffer_finilize()
                end
            end 
        end
		
        function h264_tap.reset()
        end
		
        function h264_tap.draw() 
        end
		
        local function remove() 
            if fp then 
                fp:close()
                fp = nil
            end
            h264_tap:remove()
        end 
		
        log("Start")
		
        text_window:set_atclose(remove)
		
        log("phase 1")
        pass = 0
        retap_packets()
        
        log("phase 2:  max_packet_count = "..tostring(max_packet_count))
        pass = 1
        retap_packets()

        if fp ~= nil then 
           fp:close()
           fp = nil
           log("Video stream written to " .. filename)
        end
        
        -- Print SPS/PPS summary at the end
        print_sps_pps_summary()
        
        log("End")
	end

	register_menu("Extract h264 stream from RTP", extract_h264_from_rtp, MENU_TOOLS_UNSORTED)
end
