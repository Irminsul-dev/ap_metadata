pub fn check_decryption_result(data: &[u8]) -> bool {
    // SIGNATURE: "CODEPHIL", OFFSET: 0x148
    const CODEPHIL_OFFSET: usize = 0x148;
    const CODEPHIL_SIGNATURE: &[u8] = b"CODEPHIL";

    let signature_data = &data[CODEPHIL_OFFSET..CODEPHIL_OFFSET + CODEPHIL_SIGNATURE.len()];
    tracing::debug!("Signature Data: {:?}, Expected: {:?}", signature_data, CODEPHIL_SIGNATURE);

    signature_data == CODEPHIL_SIGNATURE
}

// Opcode table regenerated from GameAssembly.dll sub_1812BE1A0.
const DECRYPT_OFFSET: &[u32] = &[
    0xCEDF1960, 0x2266D2A3, 0x60CE72DA, 0x0CCB2E35, 0x5CAA2824, 0x953DB657, 0xC7E197BE, 0x5C0A4F89,
    0x97C31428, 0x46B0024B, 0xF39383E2, 0xE01A1B1D, 0xA063016C, 0x6FA24A7F, 0xAC867B46, 0x2523C4F1,
    0x5FDE53F0, 0xEAA762F3, 0xDF5201EA, 0x3070C105, 0xA528AFB4, 0xEE745FA7, 0x3D26DBCE, 0x2E7EC359,
    0x6A98F8B8, 0x4C94949B, 0x4FB30CF2, 0xC753BFED, 0x28ED52FC, 0x885D95CF, 0x0445D956, 0x0D11EAC1,
    0x5B8F2280, 0x5A233743, 0xF233C4FA, 0x38CBB7D5, 0x9A170B44, 0x72AB8CF7, 0xE07A93DE, 0xA997DB29,
    0xEB10F148, 0x92E2EAEB, 0x4EA54A02, 0xD9E548BD, 0x33FFF88C, 0x4BCFE51F, 0x04F02B66, 0x3F0F3491,
    0xEAA28510, 0xFAC74F93, 0xEFACBC0A, 0x473112A5, 0x6B763AD4, 0xD5E03E47, 0xC9E5BFEE, 0xE93A96F9,
    0x997BFDD8, 0x1CA8053B, 0x5B433B12, 0x7B43B58D, 0xAB3BF21C, 0xC116386F, 0x4D2E7176, 0xC320A261,
    0x49097BA0, 0x1CC0ABE3, 0xDB35E71A, 0x7535D175, 0x60873E64, 0x864F7397, 0xE2B15FFE, 0x958BF6C9,
    0x516B1E68, 0xDB30E38B, 0x15A5E022, 0x6F24065D, 0x57823FAC, 0x518D8FBF, 0x54E9AB86, 0x158B3431,
    0x55F50630, 0x267C4C33, 0x7588462A, 0xA4AEF445, 0x67CB15F4, 0xFC762CE7, 0xF566740E, 0xB2F0FA99,
    0xD9AF52F8, 0xFE0A85DB, 0x63263932, 0xA97B3B2D, 0x70F3E13C, 0x18D2EB0F, 0x7D4AD996, 0xF6D3EA01,
    0x23D624C0, 0xE4A73083, 0x4C9CD93A, 0x4FB17B15, 0xA702C184, 0x0B116A37, 0xBDCDFC1E, 0x720EA269,
    0x74599B88, 0x4301EC2B, 0x7E5D4642, 0x1E7E53FD, 0x2EF1D6CC, 0x34C34A5F, 0x20BAFBA6, 0x3BBFC3D1,
    0x885DD750, 0xDA2E58D3, 0xCBACA04A, 0x589265E5, 0x0B2F4114, 0x2F1E2B87, 0xF8F0F82E, 0xFFC9EE39,
    0x6EBAF818, 0x4624167B, 0x07240752, 0x92A250CD, 0x581D205C, 0x157BADAF, 0xA2E311B6, 0x9D53C1A1,
    0xAC7D1DE0, 0x903EC523, 0x4B309B5A, 0xD9E6B4B5, 0xD89194A4, 0xDFD970D7, 0x7518683E, 0x5547DE09,
    0xB16468A8, 0xD1BE04CB, 0x12937C62, 0x6A9C319D, 0xD256BDEC, 0xCD5914FF, 0x80AC1BC6, 0x88D4E371,
    0x9C64F870, 0xE6457573, 0x20E1CA6A, 0xF6836785, 0x3AAABC34, 0xDEC03A27, 0x21CD4C4E, 0x07ED71D9,
    0x5026ED38, 0x2E5CB71B, 0x3B04A572, 0x7B60F66D, 0x32BFAF7C, 0x60F8804F, 0x603F19D6, 0xEFC82941,
    0xD7866700, 0x61EF69C3, 0xAFB92D7A, 0xA97D7E55, 0xD43BB7C4, 0x878F8777, 0x1FD8A45E, 0x195FA9A9,
    0x1A1385C8, 0x72CD2D6B, 0xB0108282, 0xDA259F3D, 0x4DB8F50C, 0x1736EF9F, 0x21050BE6, 0x17F29311,
    0xE0926990, 0x7F29A213, 0x77EFC48A, 0x9629F925, 0x4F458754, 0x204458C7, 0xD143706E, 0xC7838579,
    0x297B3258, 0xD41C67BB, 0x46901392, 0xAC5F2C0D, 0xC6E38E9C, 0xC93162EF, 0xEBA6F1F6, 0x6B5920E1,
    0xCD7A0020, 0x00211E63, 0x26FE8F9A, 0xD81DD7F5, 0xED092AE4, 0x291BAE17, 0xE956B07E, 0x5C7E0549,
    0x73EEF2E8, 0xF597660B, 0x889C58A2, 0xF7C29CDD, 0xA1207C2C, 0x3244DA3F, 0x420DCC06, 0x4840D2B1,
    0xD76E2AB0, 0x3D42DEB3, 0xA79E8EAA, 0xD32E1AC5, 0x1607A274, 0xAC928767, 0x7C9B648E, 0xFEB42919,
    0x5A3FC778, 0x38CB285B, 0xC58E51B2, 0x7244F1AD, 0xCE90BDBC, 0x400E558F, 0x0F629A16, 0xD12EA881,
    0xEADFE940, 0x753BE303, 0x31C8C1BA, 0x036FC195, 0xEA01EE04, 0x8F65E4B7, 0x10DA8C9E, 0x80CAF0E9,
    0x387EB008, 0x0D84AEAB, 0x21FEFEC2, 0x521B2A7D, 0xC095534C, 0x626AD4DF, 0xB80E5C26, 0xBCE7A251,
    0x37803BD0, 0x1CF92B53, 0x5AB628CA, 0xCD37CC65, 0xCFF90D94, 0xE092C607, 0xAD1D28AE, 0x31A75CB9,
    0xF5FCAC98, 0x41D0F8FB, 0xA7C75FD2, 0x1DBA474D, 0xF7CF3CDC, 0xDB77582F, 0x29BA1236, 0x2670C021,
];

fn read_src(metadata: &mut [u8], index: usize) -> u8 {
    metadata[0x8 + index]
}

fn read_dst(metadata: &mut [u8], offset: u32, index: usize) -> u8 {
    metadata[0x148 + offset as usize + index]
}

fn write_dst(metadata: &mut [u8], offset: u32, index: usize, value: u8) {
    metadata[0x148 + offset as usize + index] = value;
}

pub fn decrypt_blockly(
    key: &[u8],
    metadata: &mut [u8],
    offset: u32,
    block_size: u32,
) {
    if block_size == 0 {
        return;
    }

    // Decrypt
    let mut i = 0;
    while i < key.len() {
        // get dst decryption offset value and the current value in the dst
        let dst_index = (DECRYPT_OFFSET[key[i] as usize] % block_size) as usize;
        let current = read_dst(metadata, offset, dst_index);

        // match key[i] to decrypt
        match key[i] {
            0x00 => {
                let rotate = (read_src(metadata, 163).wrapping_add(2)) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0x01 => {
                let value = current ^ read_src(metadata, 218) ^ 0x35;
                write_dst(metadata, offset, dst_index, value);
            }
            0x02 => {
                let value = current ^ read_src(metadata, 53) ^ 0x24;
                write_dst(metadata, offset, dst_index, value);
            }
            0x03 => {
                let rotate = (read_src(metadata, 36).wrapping_sub(1)) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0x04 => {
                let rotate = (read_src(metadata, 87).wrapping_sub(2)) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0x05 => {
                let rotate = (read_src(metadata, 190).wrapping_add(1)) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0x06 => {
                let new_index = ((read_src(metadata, 137) as u32)
                    .wrapping_add(0x97C31428) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0x07 => {
                let rotate = (read_src(metadata, 40).wrapping_add(3)) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0x08 => {
                let value = current ^ read_src(metadata, 75) ^ 0xE2;
                write_dst(metadata, offset, dst_index, value);
            }
            0x09 => {
                let new_index = ((read_src(metadata, 226) as u32)
                    .wrapping_add(0xE01A1B1D) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0x0A => {
                let value = current.wrapping_sub(read_src(metadata, 29)).wrapping_sub(108);
                write_dst(metadata, offset, dst_index, value);
            }
            0x0B => {
                let new_index = ((read_src(metadata, 108) as u32)
                    .wrapping_add(0x6FA24A7F) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0x0C => {
                let new_index = ((read_src(metadata, 127) as u32)
                    .wrapping_add(0xAC867B46) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index);
                write_dst(metadata, offset, dst_index, value);
                write_dst(metadata, offset, new_index, current);
            }
            0x0D => {
                let value = current.wrapping_sub(read_src(metadata, 70)).wrapping_add(15);
                write_dst(metadata, offset, dst_index, value);
            }
            0x0E => {
                let new_index = ((read_src(metadata, 241) as u32)
                    .wrapping_add(0x5FDE53F0) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0x0F => {
                let rotate = (read_src(metadata, 240).wrapping_add(3)) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0x10 => {
                let rotate = (read_src(metadata, 243).wrapping_add(2)) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0x11 => {
                let rotate = (read_src(metadata, 234).wrapping_sub(3)) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0x12 => {
                let value = current ^ read_src(metadata, 5) ^ 0xB4;
                write_dst(metadata, offset, dst_index, value);
            }
            0x13 => {
                let new_index = ((read_src(metadata, 180) as u32)
                    .wrapping_add(0xEE745FA7) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index);
                write_dst(metadata, offset, dst_index, value);
                write_dst(metadata, offset, new_index, current);
            }
            0x14 => {
                let value = current ^ read_src(metadata, 167) ^ 0xCE;
                write_dst(metadata, offset, dst_index, value);
            }
            0x15 => {
                let new_index = ((read_src(metadata, 206) as u32)
                    .wrapping_add(0x2E7EC359) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0x16 => {
                let value = current ^ read_src(metadata, 89) ^ 0xB8;
                write_dst(metadata, offset, dst_index, value);
            }
            0x17 => {
                let value = current.wrapping_sub(read_src(metadata, 184)).wrapping_add(101);
                write_dst(metadata, offset, dst_index, value);
            }
            0x18 => {
                let rotate = (read_src(metadata, 155).wrapping_add(2)) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0x19 => {
                let value = current.wrapping_sub(read_src(metadata, 242)).wrapping_add(19);
                write_dst(metadata, offset, dst_index, value);
            }
            0x1A => {
                let value = current ^ read_src(metadata, 237) ^ 0xFC;
                write_dst(metadata, offset, dst_index, value);
            }
            0x1B => {
                let new_index = ((read_src(metadata, 252) as u32)
                    .wrapping_add(0x885D95CF) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index);
                write_dst(metadata, offset, dst_index, value);
                write_dst(metadata, offset, new_index, current);
            }
            0x1C => {
                let new_index = ((read_src(metadata, 207) as u32)
                    .wrapping_add(0x0445D956) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index);
                write_dst(metadata, offset, dst_index, value);
                write_dst(metadata, offset, new_index, current);
            }
            0x1D => {
                let value = current ^ read_src(metadata, 86) ^ 0xC1;
                write_dst(metadata, offset, dst_index, value);
            }
            0x1E => {
                let value = current.wrapping_sub(read_src(metadata, 193)).wrapping_sub(128);
                write_dst(metadata, offset, dst_index, value);
            }
            0x1F => {
                let value = current ^ read_src(metadata, 128) ^ 0x43;
                write_dst(metadata, offset, dst_index, value);
            }
            0x20 => {
                let value = current.wrapping_sub(read_src(metadata, 67)).wrapping_add(6);
                write_dst(metadata, offset, dst_index, value);
            }
            0x21 => {
                let new_index = ((read_src(metadata, 250) as u32)
                    .wrapping_add(0x38CBB7D5) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index);
                write_dst(metadata, offset, dst_index, value);
                write_dst(metadata, offset, new_index, current);
            }
            0x22 => {
                let value = current.wrapping_sub(read_src(metadata, 213)).wrapping_sub(68);
                write_dst(metadata, offset, dst_index, value);
            }
            0x23 => {
                let new_index = ((read_src(metadata, 68) as u32)
                    .wrapping_add(0x72AB8CF7) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index);
                write_dst(metadata, offset, dst_index, value);
                write_dst(metadata, offset, new_index, current);
            }
            0x24 => {
                let rotate = (read_src(metadata, 247).wrapping_sub(2)) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0x25 => {
                let value = current ^ read_src(metadata, 222) ^ 0x29;
                write_dst(metadata, offset, dst_index, value);
            }
            0x26 => {
                let value = current.wrapping_sub(read_src(metadata, 41)).wrapping_sub(72);
                write_dst(metadata, offset, dst_index, value);
            }
            0x27 => {
                let new_index = ((read_src(metadata, 72) as u32)
                    .wrapping_add(0x92E2EAEB) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index);
                write_dst(metadata, offset, dst_index, value);
                write_dst(metadata, offset, new_index, current);
            }
            0x28 => {
                let value = current ^ read_src(metadata, 235) ^ 0x02;
                write_dst(metadata, offset, dst_index, value);
            }
            0x29 => {
                let value = current ^ read_src(metadata, 2) ^ 0xBD;
                write_dst(metadata, offset, dst_index, value);
            }
            0x2A => {
                let rotate = (read_src(metadata, 189).wrapping_sub(4)) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0x2B => {
                let value = current.wrapping_sub(read_src(metadata, 140)).wrapping_sub(31);
                write_dst(metadata, offset, dst_index, value);
            }
            0x2C => {
                let rotate = (read_src(metadata, 31).wrapping_sub(2)) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0x2D => {
                let new_index = ((read_src(metadata, 102) as u32)
                    .wrapping_add(0x3F0F3491) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index);
                write_dst(metadata, offset, dst_index, value);
                write_dst(metadata, offset, new_index, current);
            }
            0x2E => {
                let rotate = (read_src(metadata, 145)) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0x2F => {
                let new_index = ((read_src(metadata, 16) as u32)
                    .wrapping_add(0xFAC74F93) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index);
                write_dst(metadata, offset, dst_index, value);
                write_dst(metadata, offset, new_index, current);
            }
            0x30 => {
                let rotate = (read_src(metadata, 147).wrapping_add(2)) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0x31 => {
                let value = current ^ read_src(metadata, 10) ^ 0xA5;
                write_dst(metadata, offset, dst_index, value);
            }
            0x32 => {
                let value = current ^ read_src(metadata, 165) ^ 0xD4;
                write_dst(metadata, offset, dst_index, value);
            }
            0x33 => {
                let value = current ^ read_src(metadata, 212) ^ 0x47;
                write_dst(metadata, offset, dst_index, value);
            }
            0x34 => {
                let rotate = (read_src(metadata, 71).wrapping_sub(2)) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0x35 => {
                let new_index = ((read_src(metadata, 238) as u32)
                    .wrapping_add(0xE93A96F9) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0x36 => {
                let value = current ^ read_src(metadata, 249) ^ 0xD8;
                write_dst(metadata, offset, dst_index, value);
            }
            0x37 => {
                let value = current ^ read_src(metadata, 216) ^ 0x3B;
                write_dst(metadata, offset, dst_index, value);
            }
            0x38 => {
                let rotate = (read_src(metadata, 59).wrapping_add(2)) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0x39 => {
                let value = current ^ read_src(metadata, 18) ^ 0x8D;
                write_dst(metadata, offset, dst_index, value);
            }
            0x3A => {
                let value = current ^ read_src(metadata, 141) ^ 0x1C;
                write_dst(metadata, offset, dst_index, value);
            }
            0x3B => {
                let value = current ^ read_src(metadata, 28) ^ 0x6F;
                write_dst(metadata, offset, dst_index, value);
            }
            0x3C => {
                let value = current ^ read_src(metadata, 111) ^ 0x76;
                write_dst(metadata, offset, dst_index, value);
            }
            0x3D => {
                let new_index = ((read_src(metadata, 118) as u32)
                    .wrapping_add(0xC320A261) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index);
                write_dst(metadata, offset, dst_index, value);
                write_dst(metadata, offset, new_index, current);
            }
            0x3E => {
                let value = current ^ read_src(metadata, 97) ^ 0xA0;
                write_dst(metadata, offset, dst_index, value);
            }
            0x3F => {
                let new_index = ((read_src(metadata, 160) as u32)
                    .wrapping_add(0x1CC0ABE3) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index);
                write_dst(metadata, offset, dst_index, value);
                write_dst(metadata, offset, new_index, current);
            }
            0x40 => {
                let rotate = (read_src(metadata, 227).wrapping_add(2)) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0x41 => {
                let value = current.wrapping_sub(read_src(metadata, 26)).wrapping_sub(117);
                write_dst(metadata, offset, dst_index, value);
            }
            0x42 => {
                let value = current ^ read_src(metadata, 117) ^ 0x64;
                write_dst(metadata, offset, dst_index, value);
            }
            0x43 => {
                let new_index = ((read_src(metadata, 100) as u32)
                    .wrapping_add(0x864F7397) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0x44 => {
                let rotate = (read_src(metadata, 151).wrapping_sub(2)) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0x45 => {
                let value = current.wrapping_sub(read_src(metadata, 254)).wrapping_add(55);
                write_dst(metadata, offset, dst_index, value);
            }
            0x46 => {
                let new_index = ((read_src(metadata, 201) as u32)
                    .wrapping_add(0x516B1E68) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0x47 => {
                let rotate = (read_src(metadata, 104).wrapping_add(3)) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0x48 => {
                let new_index = ((read_src(metadata, 139) as u32)
                    .wrapping_add(0x15A5E022) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index);
                write_dst(metadata, offset, dst_index, value);
                write_dst(metadata, offset, new_index, current);
            }
            0x49 => {
                let value = current ^ read_src(metadata, 34) ^ 0x5D;
                write_dst(metadata, offset, dst_index, value);
            }
            0x4A => {
                let new_index = ((read_src(metadata, 93) as u32)
                    .wrapping_add(0x57823FAC) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index);
                write_dst(metadata, offset, dst_index, value);
                write_dst(metadata, offset, new_index, current);
            }
            0x4B => {
                let new_index = ((read_src(metadata, 172) as u32)
                    .wrapping_add(0x518D8FBF) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0x4C => {
                let rotate = (read_src(metadata, 191).wrapping_sub(2)) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0x4D => {
                let value = current.wrapping_sub(read_src(metadata, 134)).wrapping_sub(49);
                write_dst(metadata, offset, dst_index, value);
            }
            0x4E => {
                let new_index = ((read_src(metadata, 49) as u32)
                    .wrapping_add(0x55F50630) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index);
                write_dst(metadata, offset, dst_index, value);
                write_dst(metadata, offset, new_index, current);
            }
            0x4F => {
                let value = current.wrapping_sub(read_src(metadata, 48)).wrapping_sub(51);
                write_dst(metadata, offset, dst_index, value);
            }
            0x50 => {
                let new_index = ((read_src(metadata, 51) as u32)
                    .wrapping_add(0x7588462A) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index);
                write_dst(metadata, offset, dst_index, value);
                write_dst(metadata, offset, new_index, current);
            }
            0x51 => {
                let value = current.wrapping_sub(read_src(metadata, 42)).wrapping_sub(69);
                write_dst(metadata, offset, dst_index, value);
            }
            0x52 => {
                let rotate = (read_src(metadata, 69).wrapping_sub(4)) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0x53 => {
                let rotate = (read_src(metadata, 244).wrapping_sub(1)) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0x54 => {
                let value = current ^ read_src(metadata, 231) ^ 0x0E;
                write_dst(metadata, offset, dst_index, value);
            }
            0x55 => {
                let value = current.wrapping_sub(read_src(metadata, 14)).wrapping_add(103);
                write_dst(metadata, offset, dst_index, value);
            }
            0x56 => {
                let value = current.wrapping_sub(read_src(metadata, 153)).wrapping_add(8);
                write_dst(metadata, offset, dst_index, value);
            }
            0x57 => {
                let value = current ^ read_src(metadata, 248) ^ 0xDB;
                write_dst(metadata, offset, dst_index, value);
            }
            0x58 => {
                let new_index = ((read_src(metadata, 219) as u32)
                    .wrapping_add(0x63263932) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index);
                write_dst(metadata, offset, dst_index, value);
                write_dst(metadata, offset, new_index, current);
            }
            0x59 => {
                let value = current.wrapping_sub(read_src(metadata, 50)).wrapping_sub(45);
                write_dst(metadata, offset, dst_index, value);
            }
            0x5A => {
                let new_index = ((read_src(metadata, 45) as u32)
                    .wrapping_add(0x70F3E13C) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index);
                write_dst(metadata, offset, dst_index, value);
                write_dst(metadata, offset, new_index, current);
            }
            0x5B => {
                let value = current.wrapping_sub(read_src(metadata, 60)).wrapping_sub(15);
                write_dst(metadata, offset, dst_index, value);
            }
            0x5C => {
                let rotate = (read_src(metadata, 15).wrapping_sub(2)) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0x5D => {
                let value = current.wrapping_add(!read_src(metadata, 150));
                write_dst(metadata, offset, dst_index, value);
            }
            0x5E => {
                let value = current ^ read_src(metadata, 1) ^ 0xC0;
                write_dst(metadata, offset, dst_index, value);
            }
            0x5F => {
                let rotate = (read_src(metadata, 192).wrapping_add(3)) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0x60 => {
                let value = current.wrapping_sub(read_src(metadata, 131)).wrapping_sub(58);
                write_dst(metadata, offset, dst_index, value);
            }
            0x61 => {
                let new_index = ((read_src(metadata, 58) as u32)
                    .wrapping_add(0x4FB17B15) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index);
                write_dst(metadata, offset, dst_index, value);
                write_dst(metadata, offset, new_index, current);
            }
            0x62 => {
                let new_index = ((read_src(metadata, 21) as u32)
                    .wrapping_add(0xA702C184) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index);
                write_dst(metadata, offset, dst_index, value);
                write_dst(metadata, offset, new_index, current);
            }
            0x63 => {
                let rotate = (read_src(metadata, 132).wrapping_sub(1)) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0x64 => {
                let new_index = ((read_src(metadata, 55) as u32)
                    .wrapping_add(0xBDCDFC1E) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index);
                write_dst(metadata, offset, dst_index, value);
                write_dst(metadata, offset, new_index, current);
            }
            0x65 => {
                let value = current ^ read_src(metadata, 30) ^ 0x69;
                write_dst(metadata, offset, dst_index, value);
            }
            0x66 => {
                let rotate = (read_src(metadata, 105)) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0x67 => {
                let rotate = (read_src(metadata, 136).wrapping_add(3)) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0x68 => {
                let value = current.wrapping_sub(read_src(metadata, 43)).wrapping_sub(66);
                write_dst(metadata, offset, dst_index, value);
            }
            0x69 => {
                let value = current ^ read_src(metadata, 66) ^ 0xFD;
                write_dst(metadata, offset, dst_index, value);
            }
            0x6A => {
                let value = current.wrapping_sub(read_src(metadata, 253)).wrapping_add(52);
                write_dst(metadata, offset, dst_index, value);
            }
            0x6B => {
                let new_index = ((read_src(metadata, 204) as u32)
                    .wrapping_add(0x34C34A5F) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index);
                write_dst(metadata, offset, dst_index, value);
                write_dst(metadata, offset, new_index, current);
            }
            0x6C => {
                let value = current ^ read_src(metadata, 95) ^ 0xA6;
                write_dst(metadata, offset, dst_index, value);
            }
            0x6D => {
                let new_index = ((read_src(metadata, 166) as u32)
                    .wrapping_add(0x3BBFC3D1) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index);
                write_dst(metadata, offset, dst_index, value);
                write_dst(metadata, offset, new_index, current);
            }
            0x6E => {
                let value = current ^ read_src(metadata, 209) ^ 0x50;
                write_dst(metadata, offset, dst_index, value);
            }
            0x6F => {
                let value = current.wrapping_sub(read_src(metadata, 80)).wrapping_add(45);
                write_dst(metadata, offset, dst_index, value);
            }
            0x70 => {
                let value = current ^ read_src(metadata, 211) ^ 0x4A;
                write_dst(metadata, offset, dst_index, value);
            }
            0x71 => {
                let rotate = (read_src(metadata, 74).wrapping_sub(3)) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0x72 => {
                let rotate = (read_src(metadata, 229).wrapping_sub(4)) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0x73 => {
                let new_index = ((read_src(metadata, 20) as u32)
                    .wrapping_add(0x2F1E2B87) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0x74 => {
                let rotate = (read_src(metadata, 135).wrapping_sub(2)) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0x75 => {
                let rotate = (read_src(metadata, 46).wrapping_add(1)) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0x76 => {
                let new_index = ((read_src(metadata, 57) as u32)
                    .wrapping_add(0x6EBAF818) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0x77 => {
                let value = current ^ read_src(metadata, 24) ^ 0x7B;
                write_dst(metadata, offset, dst_index, value);
            }
            0x78 => {
                let new_index = ((read_src(metadata, 123) as u32)
                    .wrapping_add(0x07240752) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index);
                write_dst(metadata, offset, dst_index, value);
                write_dst(metadata, offset, new_index, current);
            }
            0x79 => {
                let value = current.wrapping_sub(read_src(metadata, 82)).wrapping_add(51);
                write_dst(metadata, offset, dst_index, value);
            }
            0x7A => {
                let new_index = ((read_src(metadata, 205) as u32)
                    .wrapping_add(0x581D205C) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0x7B => {
                let value = current.wrapping_sub(read_src(metadata, 92)).wrapping_add(81);
                write_dst(metadata, offset, dst_index, value);
            }
            0x7C => {
                let new_index = ((read_src(metadata, 175) as u32)
                    .wrapping_add(0xA2E311B6) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index);
                write_dst(metadata, offset, dst_index, value);
                write_dst(metadata, offset, new_index, current);
            }
            0x7D => {
                let new_index = ((read_src(metadata, 182) as u32)
                    .wrapping_add(0x9D53C1A1) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0x7E => {
                let value = current.wrapping_sub(read_src(metadata, 161)).wrapping_add(32);
                write_dst(metadata, offset, dst_index, value);
            }
            0x7F => {
                let new_index = ((read_src(metadata, 224) as u32)
                    .wrapping_add(0x903EC523) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index);
                write_dst(metadata, offset, dst_index, value);
                write_dst(metadata, offset, new_index, current);
            }
            0x80 => {
                let new_index = ((read_src(metadata, 35) as u32)
                    .wrapping_add(0x4B309B5A) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0x81 => {
                let rotate = (read_src(metadata, 90).wrapping_sub(3)) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0x82 => {
                let value = current ^ read_src(metadata, 181) ^ 0xA4;
                write_dst(metadata, offset, dst_index, value);
            }
            0x83 => {
                let new_index = ((read_src(metadata, 164) as u32)
                    .wrapping_add(0xDFD970D7) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0x84 => {
                let new_index = ((read_src(metadata, 215) as u32)
                    .wrapping_add(0x7518683E) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0x85 => {
                let new_index = ((read_src(metadata, 62) as u32)
                    .wrapping_add(0x5547DE09) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0x86 => {
                let new_index = ((read_src(metadata, 9) as u32)
                    .wrapping_add(0xB16468A8) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0x87 => {
                let new_index = ((read_src(metadata, 168) as u32)
                    .wrapping_add(0xD1BE04CB) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index);
                write_dst(metadata, offset, dst_index, value);
                write_dst(metadata, offset, new_index, current);
            }
            0x88 => {
                let new_index = ((read_src(metadata, 203) as u32)
                    .wrapping_add(0x12937C62) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index);
                write_dst(metadata, offset, dst_index, value);
                write_dst(metadata, offset, new_index, current);
            }
            0x89 => {
                let new_index = ((read_src(metadata, 98) as u32)
                    .wrapping_add(0x6A9C319D) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index);
                write_dst(metadata, offset, dst_index, value);
                write_dst(metadata, offset, new_index, current);
            }
            0x8A => {
                let rotate = (read_src(metadata, 157).wrapping_sub(4)) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0x8B => {
                let value = current.wrapping_sub(read_src(metadata, 236));
                write_dst(metadata, offset, dst_index, value);
            }
            0x8C => {
                let new_index = ((read_src(metadata, 255) as u32)
                    .wrapping_add(0x80AC1BC6) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index);
                write_dst(metadata, offset, dst_index, value);
                write_dst(metadata, offset, new_index, current);
            }
            0x8D => {
                let new_index = ((read_src(metadata, 198) as u32)
                    .wrapping_add(0x88D4E371) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0x8E => {
                let value = current.wrapping_sub(read_src(metadata, 113)).wrapping_sub(112);
                write_dst(metadata, offset, dst_index, value);
            }
            0x8F => {
                let rotate = (read_src(metadata, 112).wrapping_add(3)) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0x90 => {
                let value = current ^ read_src(metadata, 115) ^ 0x6A;
                write_dst(metadata, offset, dst_index, value);
            }
            0x91 => {
                let new_index = ((read_src(metadata, 106) as u32)
                    .wrapping_add(0xF6836785) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0x92 => {
                let value = current.wrapping_sub(read_src(metadata, 133)).wrapping_sub(52);
                write_dst(metadata, offset, dst_index, value);
            }
            0x93 => {
                let value = current.wrapping_sub(read_src(metadata, 52)).wrapping_sub(39);
                write_dst(metadata, offset, dst_index, value);
            }
            0x94 => {
                let value = current ^ read_src(metadata, 39) ^ 0x4E;
                write_dst(metadata, offset, dst_index, value);
            }
            0x95 => {
                let new_index = ((read_src(metadata, 78) as u32)
                    .wrapping_add(0x07ED71D9) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0x96 => {
                let new_index = ((read_src(metadata, 217) as u32)
                    .wrapping_add(0x5026ED38) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0x97 => {
                let value = current.wrapping_sub(read_src(metadata, 56)).wrapping_sub(27);
                write_dst(metadata, offset, dst_index, value);
            }
            0x98 => {
                let new_index = ((read_src(metadata, 27) as u32)
                    .wrapping_add(0x3B04A572) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index);
                write_dst(metadata, offset, dst_index, value);
                write_dst(metadata, offset, new_index, current);
            }
            0x99 => {
                let rotate = (read_src(metadata, 114).wrapping_sub(3)) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0x9A => {
                let value = current.wrapping_sub(read_src(metadata, 109)).wrapping_sub(124);
                write_dst(metadata, offset, dst_index, value);
            }
            0x9B => {
                let new_index = ((read_src(metadata, 124) as u32)
                    .wrapping_add(0x60F8804F) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0x9C => {
                let new_index = ((read_src(metadata, 79) as u32)
                    .wrapping_add(0x603F19D6) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index);
                write_dst(metadata, offset, dst_index, value);
                write_dst(metadata, offset, new_index, current);
            }
            0x9D => {
                let rotate = (read_src(metadata, 214).wrapping_add(1)) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0x9E => {
                let value = current ^ read_src(metadata, 65);
                write_dst(metadata, offset, dst_index, value);
            }
            0x9F => {
                let value = current.wrapping_sub(read_src(metadata, 0)).wrapping_add(61);
                write_dst(metadata, offset, dst_index, value);
            }
            0xA0 => {
                let new_index = ((read_src(metadata, 195) as u32)
                    .wrapping_add(0xAFB92D7A) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0xA1 => {
                let value = current ^ read_src(metadata, 122) ^ 0x55;
                write_dst(metadata, offset, dst_index, value);
            }
            0xA2 => {
                let new_index = ((read_src(metadata, 85) as u32)
                    .wrapping_add(0xD43BB7C4) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index);
                write_dst(metadata, offset, dst_index, value);
                write_dst(metadata, offset, new_index, current);
            }
            0xA3 => {
                let value = current.wrapping_sub(read_src(metadata, 196)).wrapping_sub(119);
                write_dst(metadata, offset, dst_index, value);
            }
            0xA4 => {
                let new_index = ((read_src(metadata, 119) as u32)
                    .wrapping_add(0x1FD8A45E) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index);
                write_dst(metadata, offset, dst_index, value);
                write_dst(metadata, offset, new_index, current);
            }
            0xA5 => {
                let value = current ^ read_src(metadata, 94) ^ 0xA9;
                write_dst(metadata, offset, dst_index, value);
            }
            0xA6 => {
                let value = current ^ read_src(metadata, 169) ^ 0xC8;
                write_dst(metadata, offset, dst_index, value);
            }
            0xA7 => {
                let new_index = ((read_src(metadata, 200) as u32)
                    .wrapping_add(0x72CD2D6B) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index);
                write_dst(metadata, offset, dst_index, value);
                write_dst(metadata, offset, new_index, current);
            }
            0xA8 => {
                let value = current ^ read_src(metadata, 107) ^ 0x82;
                write_dst(metadata, offset, dst_index, value);
            }
            0xA9 => {
                let new_index = ((read_src(metadata, 130) as u32)
                    .wrapping_add(0xDA259F3D) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0xAA => {
                let new_index = ((read_src(metadata, 61) as u32)
                    .wrapping_add(0x4DB8F50C) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0xAB => {
                let value = current.wrapping_sub(read_src(metadata, 12)).wrapping_add(97);
                write_dst(metadata, offset, dst_index, value);
            }
            0xAC => {
                let new_index = ((read_src(metadata, 159) as u32)
                    .wrapping_add(0x21050BE6) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index);
                write_dst(metadata, offset, dst_index, value);
                write_dst(metadata, offset, new_index, current);
            }
            0xAD => {
                let value = current ^ read_src(metadata, 230) ^ 0x11;
                write_dst(metadata, offset, dst_index, value);
            }
            0xAE => {
                let new_index = ((read_src(metadata, 17) as u32)
                    .wrapping_add(0xE0926990) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0xAF => {
                let value = current ^ read_src(metadata, 144) ^ 0x13;
                write_dst(metadata, offset, dst_index, value);
            }
            0xB0 => {
                let rotate = (read_src(metadata, 19).wrapping_add(2)) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0xB1 => {
                let rotate = (read_src(metadata, 138).wrapping_sub(3)) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0xB2 => {
                let rotate = (read_src(metadata, 37).wrapping_sub(4)) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0xB3 => {
                let rotate = (read_src(metadata, 84).wrapping_sub(1)) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0xB4 => {
                let new_index = ((read_src(metadata, 199) as u32)
                    .wrapping_add(0xD143706E) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index);
                write_dst(metadata, offset, dst_index, value);
                write_dst(metadata, offset, new_index, current);
            }
            0xB5 => {
                let new_index = ((read_src(metadata, 110) as u32)
                    .wrapping_add(0xC7838579) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index);
                write_dst(metadata, offset, dst_index, value);
                write_dst(metadata, offset, new_index, current);
            }
            0xB6 => {
                let new_index = ((read_src(metadata, 121) as u32)
                    .wrapping_add(0x297B3258) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index);
                write_dst(metadata, offset, dst_index, value);
                write_dst(metadata, offset, new_index, current);
            }
            0xB7 => {
                let new_index = ((read_src(metadata, 88) as u32)
                    .wrapping_add(0xD41C67BB) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index);
                write_dst(metadata, offset, dst_index, value);
                write_dst(metadata, offset, new_index, current);
            }
            0xB8 => {
                let new_index = ((read_src(metadata, 187) as u32)
                    .wrapping_add(0x46901392) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0xB9 => {
                let rotate = (read_src(metadata, 146).wrapping_sub(3)) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0xBA => {
                let new_index = ((read_src(metadata, 13) as u32)
                    .wrapping_add(0xC6E38E9C) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index);
                write_dst(metadata, offset, dst_index, value);
                write_dst(metadata, offset, new_index, current);
            }
            0xBB => {
                let value = current ^ read_src(metadata, 156) ^ 0xEF;
                write_dst(metadata, offset, dst_index, value);
            }
            0xBC => {
                let rotate = (read_src(metadata, 239).wrapping_sub(2)) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0xBD => {
                let rotate = (read_src(metadata, 246).wrapping_add(1)) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0xBE => {
                let new_index = ((read_src(metadata, 225) as u32)
                    .wrapping_add(0xCD7A0020) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0xBF => {
                let new_index = ((read_src(metadata, 32) as u32)
                    .wrapping_add(0x00211E63) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index);
                write_dst(metadata, offset, dst_index, value);
                write_dst(metadata, offset, new_index, current);
            }
            0xC0 => {
                let new_index = ((read_src(metadata, 99) as u32)
                    .wrapping_add(0x26FE8F9A) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0xC1 => {
                let new_index = ((read_src(metadata, 154) as u32)
                    .wrapping_add(0xD81DD7F5) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0xC2 => {
                let rotate = (read_src(metadata, 245).wrapping_sub(4)) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0xC3 => {
                let new_index = ((read_src(metadata, 228) as u32)
                    .wrapping_add(0x291BAE17) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index);
                write_dst(metadata, offset, dst_index, value);
                write_dst(metadata, offset, new_index, current);
            }
            0xC4 => {
                let rotate = (read_src(metadata, 23).wrapping_sub(2)) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0xC5 => {
                let value = current ^ read_src(metadata, 126) ^ 0x49;
                write_dst(metadata, offset, dst_index, value);
            }
            0xC6 => {
                let value = current.wrapping_sub(read_src(metadata, 73)).wrapping_add(24);
                write_dst(metadata, offset, dst_index, value);
            }
            0xC7 => {
                let value = current ^ read_src(metadata, 232) ^ 0x0B;
                write_dst(metadata, offset, dst_index, value);
            }
            0xC8 => {
                let value = current.wrapping_sub(read_src(metadata, 11)).wrapping_add(94);
                write_dst(metadata, offset, dst_index, value);
            }
            0xC9 => {
                let value = current.wrapping_sub(read_src(metadata, 162)).wrapping_add(35);
                write_dst(metadata, offset, dst_index, value);
            }
            0xCA => {
                let new_index = ((read_src(metadata, 221) as u32)
                    .wrapping_add(0xA1207C2C) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index);
                write_dst(metadata, offset, dst_index, value);
                write_dst(metadata, offset, new_index, current);
            }
            0xCB => {
                let rotate = (read_src(metadata, 44).wrapping_sub(1)) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0xCC => {
                let new_index = ((read_src(metadata, 63) as u32)
                    .wrapping_add(0x420DCC06) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index);
                write_dst(metadata, offset, dst_index, value);
                write_dst(metadata, offset, new_index, current);
            }
            0xCD => {
                let new_index = ((read_src(metadata, 6) as u32)
                    .wrapping_add(0x4840D2B1) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0xCE => {
                let value = current.wrapping_sub(read_src(metadata, 177)).wrapping_add(80);
                write_dst(metadata, offset, dst_index, value);
            }
            0xCF => {
                let rotate = (read_src(metadata, 176).wrapping_add(3)) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0xD0 => {
                let rotate = (read_src(metadata, 179).wrapping_add(2)) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0xD1 => {
                let new_index = ((read_src(metadata, 170) as u32)
                    .wrapping_add(0xD32E1AC5) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0xD2 => {
                let new_index = ((read_src(metadata, 197) as u32)
                    .wrapping_add(0x1607A274) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0xD3 => {
                let new_index = ((read_src(metadata, 116) as u32)
                    .wrapping_add(0xAC928767) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0xD4 => {
                let new_index = ((read_src(metadata, 103) as u32)
                    .wrapping_add(0x7C9B648E) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index);
                write_dst(metadata, offset, dst_index, value);
                write_dst(metadata, offset, new_index, current);
            }
            0xD5 => {
                let value = current ^ read_src(metadata, 142) ^ 0x19;
                write_dst(metadata, offset, dst_index, value);
            }
            0xD6 => {
                let new_index = ((read_src(metadata, 25) as u32)
                    .wrapping_add(0x5A3FC778) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index);
                write_dst(metadata, offset, dst_index, value);
                write_dst(metadata, offset, new_index, current);
            }
            0xD7 => {
                let value = current.wrapping_sub(read_src(metadata, 120)).wrapping_sub(91);
                write_dst(metadata, offset, dst_index, value);
            }
            0xD8 => {
                let value = current.wrapping_sub(read_src(metadata, 91)).wrapping_add(78);
                write_dst(metadata, offset, dst_index, value);
            }
            0xD9 => {
                let value = current ^ read_src(metadata, 178) ^ 0xAD;
                write_dst(metadata, offset, dst_index, value);
            }
            0xDA => {
                let new_index = ((read_src(metadata, 173) as u32)
                    .wrapping_add(0xCE90BDBC) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index);
                write_dst(metadata, offset, dst_index, value);
                write_dst(metadata, offset, new_index, current);
            }
            0xDB => {
                let value = current ^ read_src(metadata, 188) ^ 0x8F;
                write_dst(metadata, offset, dst_index, value);
            }
            0xDC => {
                let new_index = ((read_src(metadata, 143) as u32)
                    .wrapping_add(0x0F629A16) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0xDD => {
                let value = current.wrapping_sub(read_src(metadata, 22)).wrapping_add(127);
                write_dst(metadata, offset, dst_index, value);
            }
            0xDE => {
                let new_index = ((read_src(metadata, 129) as u32)
                    .wrapping_add(0xEADFE940) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index);
                write_dst(metadata, offset, dst_index, value);
                write_dst(metadata, offset, new_index, current);
            }
            0xDF => {
                let value = current.wrapping_sub(read_src(metadata, 64)).wrapping_sub(3);
                write_dst(metadata, offset, dst_index, value);
            }
            0xE0 => {
                let rotate = (read_src(metadata, 3).wrapping_add(2)) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0xE1 => {
                let new_index = ((read_src(metadata, 186) as u32)
                    .wrapping_add(0x036FC195) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index);
                write_dst(metadata, offset, dst_index, value);
                write_dst(metadata, offset, new_index, current);
            }
            0xE2 => {
                let rotate = (read_src(metadata, 149).wrapping_sub(4)) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0xE3 => {
                let value = current.wrapping_sub(read_src(metadata, 4)).wrapping_add(73);
                write_dst(metadata, offset, dst_index, value);
            }
            0xE4 => {
                let new_index = ((read_src(metadata, 183) as u32)
                    .wrapping_add(0x10DA8C9E) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0xE5 => {
                let value = current.wrapping_sub(read_src(metadata, 158)).wrapping_add(23);
                write_dst(metadata, offset, dst_index, value);
            }
            0xE6 => {
                let new_index = ((read_src(metadata, 233) as u32)
                    .wrapping_add(0x387EB008) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index);
                write_dst(metadata, offset, dst_index, value);
                write_dst(metadata, offset, new_index, current);
            }
            0xE7 => {
                let value = current ^ read_src(metadata, 8) ^ 0xAB;
                write_dst(metadata, offset, dst_index, value);
            }
            0xE8 => {
                let new_index = ((read_src(metadata, 171) as u32)
                    .wrapping_add(0x21FEFEC2) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index);
                write_dst(metadata, offset, dst_index, value);
                write_dst(metadata, offset, new_index, current);
            }
            0xE9 => {
                let new_index = ((read_src(metadata, 194) as u32)
                    .wrapping_add(0x521B2A7D) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0xEA => {
                let value = current.wrapping_sub(read_src(metadata, 125)).wrapping_sub(76);
                write_dst(metadata, offset, dst_index, value);
            }
            0xEB => {
                let value = current ^ read_src(metadata, 76) ^ 0xDF;
                write_dst(metadata, offset, dst_index, value);
            }
            0xEC => {
                let value = current ^ read_src(metadata, 223) ^ 0x26;
                write_dst(metadata, offset, dst_index, value);
            }
            0xED => {
                let value = current.wrapping_sub(read_src(metadata, 38)).wrapping_sub(81);
                write_dst(metadata, offset, dst_index, value);
            }
            0xEE => {
                let value = current ^ read_src(metadata, 81) ^ 0xD0;
                write_dst(metadata, offset, dst_index, value);
            }
            0xEF => {
                let rotate = (read_src(metadata, 208).wrapping_add(3)) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0xF0 => {
                let new_index = ((read_src(metadata, 83) as u32)
                    .wrapping_add(0x5AB628CA) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0xF1 => {
                let new_index = ((read_src(metadata, 202) as u32)
                    .wrapping_add(0xCD37CC65) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index);
                write_dst(metadata, offset, dst_index, value);
                write_dst(metadata, offset, new_index, current);
            }
            0xF2 => {
                let value = current ^ read_src(metadata, 101) ^ 0x94;
                write_dst(metadata, offset, dst_index, value);
            }
            0xF3 => {
                let new_index = ((read_src(metadata, 148) as u32)
                    .wrapping_add(0xE092C607) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0xF4 => {
                let rotate = (read_src(metadata, 7).wrapping_sub(2)) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0xF5 => {
                let value = current ^ read_src(metadata, 174) ^ 0xB9;
                write_dst(metadata, offset, dst_index, value);
            }
            0xF6 => {
                let new_index = ((read_src(metadata, 185) as u32)
                    .wrapping_add(0xF5FCAC98) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index);
                write_dst(metadata, offset, dst_index, value);
                write_dst(metadata, offset, new_index, current);
            }
            0xF7 => {
                let value = current ^ read_src(metadata, 152) ^ 0xFB;
                write_dst(metadata, offset, dst_index, value);
            }
            0xF8 => {
                let value = current.wrapping_sub(read_src(metadata, 251)).wrapping_add(46);
                write_dst(metadata, offset, dst_index, value);
            }
            0xF9 => {
                let new_index = ((read_src(metadata, 210) as u32)
                    .wrapping_add(0x1DBA474D) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0xFA => {
                let value = current.wrapping_sub(read_src(metadata, 77)).wrapping_add(36);
                write_dst(metadata, offset, dst_index, value);
            }
            0xFB => {
                let new_index = ((read_src(metadata, 220) as u32)
                    .wrapping_add(0xDB77582F) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index);
                write_dst(metadata, offset, dst_index, value);
                write_dst(metadata, offset, new_index, current);
            }
            0xFC => {
                let value = current.wrapping_sub(read_src(metadata, 47)).wrapping_sub(54);
                write_dst(metadata, offset, dst_index, value);
            }
            0xFD => {
                let new_index = ((read_src(metadata, 54) as u32)
                    .wrapping_add(0x2670C021) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0xFE => {
                let rotate = (read_src(metadata, 33)) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0xFF => {
                let new_index = ((read_src(metadata, 96) as u32)
                    .wrapping_add(0x2FA7B7A3) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            #[allow(unreachable_patterns)]
            _ => panic!("This should never happen, byte value must be 0x00-0xFF"),
        }
        i += 1;
    }
}
