pub fn check_decryption_result(data: &[u8]) -> bool {
    // SIGNATURE: "CODEPHIL", OFFSET: 0x148
    const CODEPHIL_OFFSET: usize = 0x148;
    const CODEPHIL_SIGNATURE: &[u8] = b"CODEPHIL";

    let signature_data = &data[CODEPHIL_OFFSET..CODEPHIL_OFFSET + CODEPHIL_SIGNATURE.len()];
    tracing::debug!("Signature Data: {:?}, Expected: {:?}", signature_data, CODEPHIL_SIGNATURE);

    signature_data == CODEPHIL_SIGNATURE
}

const DECRYPT_OFFSET: &[u32] = &[
    0xB330B7AF, 0xFE6BF3B6, 0x8CC11BA1, 0xF81D0FE0, 0xFFA6EF23, 0x26201D5A, 0x6DA02EB5, 0xCFCD26A4,
    0x82EEBAD7, 0x11808A3E, 0x8F177809, 0xF6DD9AA8, 0xC89A6ECB, 0xF8263E62, 0xFB6BEB9D, 0x7B4F8FEC,
    0x60369EFF, 0x3EBB7DC6, 0x8AAEBD71, 0x02BF6A70, 0x0F7E1F73, 0xB05FCC6A, 0xC6916185, 0x6EE8CE34,
    0xF4CE0427, 0xE74BEE4E, 0x40798BD9, 0x2B6A9F38, 0xADD9A11B, 0xA8B5E772, 0x0DD5306D, 0x08CB017C,
    0xD69E8A4F, 0x37F4FBD6, 0x5EAE8341, 0xC8BB5900, 0x749893C3, 0xE4E5AF7A, 0x627FF855, 0xBF9C49C4,
    0x2235D177, 0x598DC65E, 0xEF4843A9, 0x2F41B7C8, 0x0E8A976B, 0x6B004482, 0x9EDE593D, 0x3EF6C70C,
    0x2545799F, 0x71816DE6, 0x56856D11, 0xB4C1DB90, 0xF2E34C13, 0x6BEAC68A, 0x6CC0F325, 0xD3E89954,
    0x192322C7, 0x724F126E, 0xE1689F79, 0x04B3E458, 0x67BA51BB, 0x3BDE5592, 0x5BFC660D, 0x2973E09C,
    0xED486CEF, 0xBC09D3F6, 0xE4387AE1, 0xC4C3F220, 0x948B4863, 0x1AE8119A, 0x88E951F5, 0x550EBCE4,
    0x21D2F817, 0x8CD8D27E, 0x68FF9F49, 0x895224E8, 0xA4B5D00B, 0xCD691AA2, 0xD2E456DD, 0x33234E2C,
    0xB204643F, 0x41772E06, 0x6E0CACB1, 0x19F29CB0, 0xF9FD88B3, 0x049690AA, 0xA2CE14C5, 0x138FB474,
    0x0EC25167, 0x65B4068E, 0xB4724319, 0x05ED7978, 0x6F0A125B, 0x96F993B2, 0x418B2BAD, 0xB6260FBC,
    0x29165F8F, 0x94F27C16, 0x1E870281, 0x88BEDB40, 0xA9E70D03, 0x88EF43BA, 0xBE843B95, 0x972C8004,
    0x8CAE2EB7, 0x2AA9AE9E, 0x9E658AE9, 0xBE96E208, 0x7E8418AB, 0xE528C0C2, 0x6625E47D, 0x8BDD254C,
    0x8A5B5EDF, 0xC2E4BE26, 0xB46C7C51, 0x28D9ADD0, 0x6134D553, 0x652B2ACA, 0xC860C665, 0xAEE61F94,
    0x72939007, 0x8AC2CAAE, 0x7DBE76B9, 0x829F5E98, 0xE930E2FB, 0xE9CFA1D2, 0x4F29814D, 0x9CE98EDC,
    0xDFF0622F, 0x60F6F436, 0x52C21A21, 0xE5341460, 0x6313E1A3, 0xC3C345DA, 0x64F8B535, 0x00FD9324,
    0x11AF7557, 0xC6485ABE, 0xF5A20689, 0x3C97EF28, 0x735D714B, 0xCC0736E2, 0x2B4B021D, 0x712C4C6C,
    0x5632697F, 0x9E121E46, 0x50CCDBF1, 0x0BFF0EF0, 0xC8F131F3, 0x4C7094EA, 0xC1210805, 0x9AF3DAB4,
    0x857EDEA7, 0xBEC35ECE, 0xC5753A59, 0x825193B8, 0xDF96C39B, 0xB8287FF2, 0x197F66ED, 0xBFC65DFC,
    0x8BBE74CF, 0x525F3C56, 0x0A11C1C1, 0xDEAB9D80, 0xD279C643, 0x342C17FA, 0x61EEBED5, 0x8189F644,
    0x03BECBF7, 0x06FCD6DE, 0x98DD1229, 0x24DD4C48, 0x3EA9D9EB, 0xEFCC7D02, 0xF8FBAFBD, 0xFF18C38C,
    0xE171841F, 0x0F474E66, 0xAE55CB91, 0x21EAC010, 0x359A9E93, 0x4D2ECF0A, 0xF4B6D9A5, 0x40C0E5D4,
    0x2C6C3D47, 0xF2FDC2EE, 0xD7BE8DF9, 0xC08C18D8, 0x3FA3B43B, 0xD9CC2E12, 0x3934DC8D, 0xF4C47D1C,
    0xCA68976F, 0x2F735476, 0x119DF961, 0xADAD76A0, 0x6E80BAE3, 0x16F1BA1A, 0x1F0E5875, 0x7BD9A964,
    0x59C43297, 0xA80F22FE, 0x763EADC9, 0x4CEEF968, 0x7FD1528B, 0x12409322, 0xA9DFED5D, 0x45AA8AAC,
    0x1C00AEBF, 0xE6CC4E86, 0x7C2F4B31, 0xFD24C130, 0x0F991B33, 0xCE2DD92A, 0x4ECA3B45, 0x7D5540F4,
    0xF043ABE7, 0x2CB9F70E, 0xC4C27199, 0xACD6EDF8, 0xDABFB4DB, 0x7A82AC32, 0x4AF1E22D, 0x05EBEC3C,
    0x5DD6CA0F, 0x527B3C96, 0x7A8EC101, 0xBEC19FC0, 0x1190BF83, 0x7CDC2C3A, 0x89FF8215, 0xC6F4AC84,
    0xAEA7A937, 0x78C73F1E, 0x3FEED969, 0x3E54F688, 0xBA3BDB2B, 0x492B7942, 0x1C9FBAFD, 0x48E9A1CC,
    0x19C7E95F, 0x88E91EA6, 0xAD815AD1, 0x64351250, 0x2354A7D3, 0x0A35B34A, 0x3F032CE5, 0xA1B8EC14,
    0xFDED2A87, 0x853FFB2E, 0x60A8E539, 0x6ABA1318, 0x6652C57B, 0x1A13FA52, 0xEF5E77CD, 0xB144AB5C,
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
                let rotate = (read_src(metadata, 182).wrapping_add(1)) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0x01 => {
                let value = current.wrapping_sub(read_src(metadata, 161)).wrapping_add(32);
                write_dst(metadata, offset, dst_index, value);
            }
            0x02 => {
                let value = current ^ read_src(metadata, 224) ^ 0x23;
                write_dst(metadata, offset, dst_index, value);
            }
            0x03 => {
                let value = current.wrapping_sub(read_src(metadata, 35)).wrapping_sub(90);
                write_dst(metadata, offset, dst_index, value);
            }
            0x04 => {
                let value = current.wrapping_sub(read_src(metadata, 90)).wrapping_add(75);
                write_dst(metadata, offset, dst_index, value);
            }
            0x05 => {
                let value = current.wrapping_sub(read_src(metadata, 181)).wrapping_add(92);
                write_dst(metadata, offset, dst_index, value);
            }
            0x06 => {
                let value = current ^ read_src(metadata, 164) ^ 0xD7;
                write_dst(metadata, offset, dst_index, value);
            }
            0x07 => {
                let rotate = (read_src(metadata, 215).wrapping_sub(2)) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0x08 => {
                let value = current.wrapping_sub(read_src(metadata, 62)).wrapping_sub(9);
                write_dst(metadata, offset, dst_index, value);
            }
            0x09 => {
                let rotate = read_src(metadata, 9) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0x0A => {
                let rotate = (read_src(metadata, 168).wrapping_add(3)) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0x0B => {
                let value = current ^ read_src(metadata, 203) ^ 0x62;
                write_dst(metadata, offset, dst_index, value);
            }
            0x0C => {
                let value = current ^ read_src(metadata, 98) ^ 0x9D;
                write_dst(metadata, offset, dst_index, value);
            }
            0x0D => {
                let rotate = (read_src(metadata, 157).wrapping_sub(4)) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0x0E => {
                let new_index = ((read_src(metadata, 236) as u32)
                    .wrapping_add(1614192383) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index);
                write_dst(metadata, offset, dst_index, value);
                write_dst(metadata, offset, new_index, current);
            }
            0x0F => {
                let value = current.wrapping_sub(read_src(metadata, 255)).wrapping_add(58);
                write_dst(metadata, offset, dst_index, value);
            }
            0x10 => {
                let value = current ^ read_src(metadata, 198) ^ 0x71;
                write_dst(metadata, offset, dst_index, value);
            }
            0x11 => {
                let value = current.wrapping_sub(read_src(metadata, 113)).wrapping_sub(112);
                write_dst(metadata, offset, dst_index, value);
            }
            0x12 => {
                let new_index = ((read_src(metadata, 112) as u32)
                    .wrapping_add(259923827) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0x13 => {
                let new_index = ((read_src(metadata, 115) as u32)
                    .wrapping_sub(1335899030) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index);
                write_dst(metadata, offset, dst_index, value);
                write_dst(metadata, offset, new_index, current);
            }
            0x14 => {
                let rotate = (read_src(metadata, 106).wrapping_sub(3)) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0x15 => {
                let value = current.wrapping_sub(read_src(metadata, 133)).wrapping_sub(52);
                write_dst(metadata, offset, dst_index, value);
            }
            0x16 => {
                let new_index = ((read_src(metadata, 52) as u32)
                    .wrapping_sub(187825113) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index);
                write_dst(metadata, offset, dst_index, value);
                write_dst(metadata, offset, new_index, current);
            }
            0x17 => {
                let value = current.wrapping_sub(read_src(metadata, 39)).wrapping_sub(78);
                write_dst(metadata, offset, dst_index, value);
            }
            0x18 => {
                let new_index = ((read_src(metadata, 78) as u32)
                    .wrapping_add(1081707481) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0x19 => {
                let value = current ^ read_src(metadata, 217) ^ 0x38;
                write_dst(metadata, offset, dst_index, value);
            }
            0x1A => {
                let new_index = ((read_src(metadata, 56) as u32)
                    .wrapping_sub(1378246373) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0x1B => {
                let new_index = ((read_src(metadata, 27) as u32)
                    .wrapping_sub(1464473742) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index);
                write_dst(metadata, offset, dst_index, value);
                write_dst(metadata, offset, new_index, current);
            }
            0x1C => {
                let value = current.wrapping_sub(read_src(metadata, 114)).wrapping_sub(109);
                write_dst(metadata, offset, dst_index, value);
            }
            0x1D => {
                let rotate = (read_src(metadata, 109).wrapping_sub(4)) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0x1E => {
                let new_index = ((read_src(metadata, 124) as u32)
                    .wrapping_sub(694252977) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0x1F => {
                let rotate = (read_src(metadata, 79).wrapping_sub(2)) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0x20 => {
                let new_index = ((read_src(metadata, 214) as u32)
                    .wrapping_add(1588495169) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0x21 => {
                let value = current.wrapping_sub(read_src(metadata, 65));
                write_dst(metadata, offset, dst_index, value);
            }
            0x22 => {
                let rotate = (read_src(metadata, 0).wrapping_add(3)) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0x23 => {
                let rotate = (read_src(metadata, 195).wrapping_add(2)) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0x24 => {
                let rotate = (read_src(metadata, 122).wrapping_sub(3)) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0x25 => {
                let value = current.wrapping_sub(read_src(metadata, 85)).wrapping_add(60);
                write_dst(metadata, offset, dst_index, value);
            }
            0x26 => {
                let value = current ^ read_src(metadata, 196) ^ 0x77;
                write_dst(metadata, offset, dst_index, value);
            }
            0x27 => {
                let rotate = (read_src(metadata, 119).wrapping_sub(2)) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0x28 => {
                let new_index = ((read_src(metadata, 94) as u32)
                    .wrapping_sub(280476759) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0x29 => {
                let value = current.wrapping_sub(read_src(metadata, 169)).wrapping_add(56);
                write_dst(metadata, offset, dst_index, value);
            }
            0x2A => {
                let value = current ^ read_src(metadata, 200) ^ 0x6B;
                write_dst(metadata, offset, dst_index, value);
            }
            0x2B => {
                let new_index = ((read_src(metadata, 107) as u32)
                    .wrapping_add(1795179650) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index);
                write_dst(metadata, offset, dst_index, value);
                write_dst(metadata, offset, new_index, current);
            }
            0x2C => {
                let new_index = ((read_src(metadata, 130) as u32)
                    .wrapping_sub(1629595331) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index);
                write_dst(metadata, offset, dst_index, value);
                write_dst(metadata, offset, new_index, current);
            }
            0x2D => {
                let value = current ^ read_src(metadata, 61) ^ 0x0C;
                write_dst(metadata, offset, dst_index, value);
            }
            0x2E => {
                let value = current ^ read_src(metadata, 12) ^ 0x9F;
                write_dst(metadata, offset, dst_index, value);
            }
            0x2F => {
                let value = current ^ read_src(metadata, 159) ^ 0xE6;
                write_dst(metadata, offset, dst_index, value);
            }
            0x30 => {
                let value = current ^ read_src(metadata, 230) ^ 0x11;
                write_dst(metadata, offset, dst_index, value);
            }
            0x31 => {
                let rotate = read_src(metadata, 17) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0x32 => {
                let value = current.wrapping_sub(read_src(metadata, 144)).wrapping_sub(19);
                write_dst(metadata, offset, dst_index, value);
            }
            0x33 => {
                let value = current.wrapping_sub(read_src(metadata, 19)).wrapping_add(118);
                write_dst(metadata, offset, dst_index, value);
            }
            0x34 => {
                let value = current ^ read_src(metadata, 138) ^ 0x25;
                write_dst(metadata, offset, dst_index, value);
            }
            0x35 => {
                let value = current.wrapping_sub(read_src(metadata, 37)).wrapping_sub(84);
                write_dst(metadata, offset, dst_index, value);
            }
            0x36 => {
                let rotate = (read_src(metadata, 84).wrapping_sub(1)) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0x37 => {
                let new_index = ((read_src(metadata, 199) as u32)
                    .wrapping_add(1917784686) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index);
                write_dst(metadata, offset, dst_index, value);
                write_dst(metadata, offset, new_index, current);
            }
            0x38 => {
                let value = current ^ read_src(metadata, 110) ^ 0x79;
                write_dst(metadata, offset, dst_index, value);
            }
            0x39 => {
                let value = current ^ read_src(metadata, 121) ^ 0x58;
                write_dst(metadata, offset, dst_index, value);
            }
            0x3A => {
                let new_index = ((read_src(metadata, 88) as u32)
                    .wrapping_add(1740263867) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0x3B => {
                let value = current.wrapping_sub(read_src(metadata, 187)).wrapping_add(110);
                write_dst(metadata, offset, dst_index, value);
            }
            0x3C => {
                let rotate = (read_src(metadata, 146).wrapping_sub(3)) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0x3D => {
                let rotate = (read_src(metadata, 13).wrapping_sub(4)) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0x3E => {
                let new_index = ((read_src(metadata, 156) as u32)
                    .wrapping_sub(314020625) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index);
                write_dst(metadata, offset, dst_index, value);
                write_dst(metadata, offset, new_index, current);
            }
            0x3F => {
                let new_index = ((read_src(metadata, 239) as u32)
                    .wrapping_sub(1140206602) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index);
                write_dst(metadata, offset, dst_index, value);
                write_dst(metadata, offset, new_index, current);
            }
            0x40 => {
                let new_index = ((read_src(metadata, 246) as u32)
                    .wrapping_sub(466060575) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0x41 => {
                let value = current.wrapping_sub(read_src(metadata, 225)).wrapping_sub(32);
                write_dst(metadata, offset, dst_index, value);
            }
            0x42 => {
                let value = current.wrapping_sub(read_src(metadata, 32)).wrapping_sub(99);
                write_dst(metadata, offset, dst_index, value);
            }
            0x43 => {
                let rotate = (read_src(metadata, 99).wrapping_add(2)) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0x44 => {
                let value = current.wrapping_sub(read_src(metadata, 154)).wrapping_add(11);
                write_dst(metadata, offset, dst_index, value);
            }
            0x45 => {
                let value = current ^ read_src(metadata, 245) ^ 0xE4;
                write_dst(metadata, offset, dst_index, value);
            }
            0x46 => {
                let new_index = ((read_src(metadata, 228) as u32)
                    .wrapping_add(567474199) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0x47 => {
                let rotate = (read_src(metadata, 23).wrapping_sub(2)) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0x48 => {
                let value = current ^ read_src(metadata, 126) ^ 0x49;
                write_dst(metadata, offset, dst_index, value);
            }
            0x49 => {
                let value = current ^ read_src(metadata, 73) ^ 0xE8;
                write_dst(metadata, offset, dst_index, value);
            }
            0x4A => {
                let rotate = (read_src(metadata, 232).wrapping_add(3)) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0x4B => {
                let new_index = ((read_src(metadata, 11) as u32)
                    .wrapping_sub(848749918) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index);
                write_dst(metadata, offset, dst_index, value);
                write_dst(metadata, offset, new_index, current);
            }
            0x4C => {
                let value = current.wrapping_sub(read_src(metadata, 162)).wrapping_add(35);
                write_dst(metadata, offset, dst_index, value);
            }
            0x4D => {
                let new_index = ((read_src(metadata, 221) as u32)
                    .wrapping_add(857951788) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index);
                write_dst(metadata, offset, dst_index, value);
                write_dst(metadata, offset, new_index, current);
            }
            0x4E => {
                let rotate = (read_src(metadata, 44).wrapping_sub(1)) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0x4F => {
                let new_index = ((read_src(metadata, 63) as u32)
                    .wrapping_add(1098329606) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0x50 => {
                let value = current ^ read_src(metadata, 6) ^ 0xB1;
                write_dst(metadata, offset, dst_index, value);
            }
            0x51 => {
                let new_index = ((read_src(metadata, 177) as u32)
                    .wrapping_add(435330224) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0x52 => {
                let value = current ^ read_src(metadata, 176) ^ 0xB3;
                write_dst(metadata, offset, dst_index, value);
            }
            0x53 => {
                let value = current.wrapping_sub(read_src(metadata, 179)).wrapping_add(86);
                write_dst(metadata, offset, dst_index, value);
            }
            0x54 => {
                let value = current.wrapping_sub(read_src(metadata, 170)).wrapping_add(59);
                write_dst(metadata, offset, dst_index, value);
            }
            0x55 => {
                let rotate = (read_src(metadata, 197).wrapping_sub(4)) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0x56 => {
                let new_index = ((read_src(metadata, 116) as u32)
                    .wrapping_add(247615847) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index);
                write_dst(metadata, offset, dst_index, value);
                write_dst(metadata, offset, new_index, current);
            }
            0x57 => {
                let new_index = ((read_src(metadata, 103) as u32)
                    .wrapping_add(1706296974) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0x58 => {
                let value = current ^ read_src(metadata, 142) ^ 0x19;
                write_dst(metadata, offset, dst_index, value);
            }
            0x59 => {
                let new_index = ((read_src(metadata, 25) as u32)
                    .wrapping_add(99449208) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0x5A => {
                let new_index = ((read_src(metadata, 120) as u32)
                    .wrapping_add(1862931035) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index);
                write_dst(metadata, offset, dst_index, value);
                write_dst(metadata, offset, new_index, current);
            }
            0x5B => {
                let rotate = (read_src(metadata, 91).wrapping_add(2)) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0x5C => {
                let value = current.wrapping_sub(read_src(metadata, 178)).wrapping_add(83);
                write_dst(metadata, offset, dst_index, value);
            }
            0x5D => {
                let new_index = ((read_src(metadata, 173) as u32)
                    .wrapping_sub(1239019588) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0x5E => {
                let value = current ^ read_src(metadata, 188) ^ 0x8F;
                write_dst(metadata, offset, dst_index, value);
            }
            0x5F => {
                let rotate = (read_src(metadata, 143).wrapping_sub(2)) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0x60 => {
                let value = current ^ read_src(metadata, 22) ^ 0x81;
                write_dst(metadata, offset, dst_index, value);
            }
            0x61 => {
                let new_index = ((read_src(metadata, 129) as u32)
                    .wrapping_sub(2000757952) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0x62 => {
                let value = current.wrapping_sub(read_src(metadata, 64)).wrapping_sub(3);
                write_dst(metadata, offset, dst_index, value);
            }
            0x63 => {
                let value = current.wrapping_sub(read_src(metadata, 3)).wrapping_add(70);
                write_dst(metadata, offset, dst_index, value);
            }
            0x64 => {
                let value = current.wrapping_sub(read_src(metadata, 186)).wrapping_add(107);
                write_dst(metadata, offset, dst_index, value);
            }
            0x65 => {
                let rotate = (read_src(metadata, 149).wrapping_sub(4)) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0x66 => {
                let value = current.wrapping_sub(read_src(metadata, 4)).wrapping_add(73);
                write_dst(metadata, offset, dst_index, value);
            }
            0x67 => {
                let new_index = ((read_src(metadata, 183) as u32)
                    .wrapping_add(715763358) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0x68 => {
                let value = current ^ read_src(metadata, 158) ^ 0xE9;
                write_dst(metadata, offset, dst_index, value);
            }
            0x69 => {
                let new_index = ((read_src(metadata, 233) as u32)
                    .wrapping_sub(1097407992) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index);
                write_dst(metadata, offset, dst_index, value);
                write_dst(metadata, offset, new_index, current);
            }
            0x6A => {
                let new_index = ((read_src(metadata, 8) as u32)
                    .wrapping_add(2122586283) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0x6B => {
                let new_index = ((read_src(metadata, 171) as u32)
                    .wrapping_sub(450314046) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0x6C => {
                let value = current ^ read_src(metadata, 194) ^ 0x7D;
                write_dst(metadata, offset, dst_index, value);
            }
            0x6D => {
                let rotate = (read_src(metadata, 125).wrapping_sub(4)) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0x6E => {
                let new_index = ((read_src(metadata, 76) as u32)
                    .wrapping_sub(1973723425) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0x6F => {
                let value = current ^ read_src(metadata, 223) ^ 0x26;
                write_dst(metadata, offset, dst_index, value);
            }
            0x70 => {
                let new_index = ((read_src(metadata, 38) as u32)
                    .wrapping_sub(1267958703) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index);
                write_dst(metadata, offset, dst_index, value);
                write_dst(metadata, offset, new_index, current);
            }
            0x71 => {
                let new_index = ((read_src(metadata, 81) as u32)
                    .wrapping_add(685354448) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0x72 => {
                let value = current.wrapping_sub(read_src(metadata, 208)).wrapping_sub(83);
                write_dst(metadata, offset, dst_index, value);
            }
            0x73 => {
                let value = current ^ read_src(metadata, 83) ^ 0xCA;
                write_dst(metadata, offset, dst_index, value);
            }
            0x74 => {
                let new_index = ((read_src(metadata, 202) as u32)
                    .wrapping_sub(933181851) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0x75 => {
                let new_index = ((read_src(metadata, 101) as u32)
                    .wrapping_sub(1360650348) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0x76 => {
                let value = current ^ read_src(metadata, 148) ^ 0x07;
                write_dst(metadata, offset, dst_index, value);
            }
            0x77 => {
                let new_index = ((read_src(metadata, 7) as u32)
                    .wrapping_sub(1966945618) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0x78 => {
                let value = current ^ read_src(metadata, 174) ^ 0xB9;
                write_dst(metadata, offset, dst_index, value);
            }
            0x79 => {
                let new_index = ((read_src(metadata, 185) as u32)
                    .wrapping_sub(2103484776) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0x7A => {
                let new_index = ((read_src(metadata, 152) as u32)
                    .wrapping_sub(382672133) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index);
                write_dst(metadata, offset, dst_index, value);
                write_dst(metadata, offset, new_index, current);
            }
            0x7B => {
                let new_index = ((read_src(metadata, 251) as u32)
                    .wrapping_sub(372268590) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0x7C => {
                let new_index = ((read_src(metadata, 210) as u32)
                    .wrapping_add(1328120141) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0x7D => {
                let value = current ^ read_src(metadata, 77) ^ 0xDC;
                write_dst(metadata, offset, dst_index, value);
            }
            0x7E => {
                let new_index = ((read_src(metadata, 220) as u32)
                    .wrapping_sub(537894353) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0x7F => {
                let value = current.wrapping_sub(read_src(metadata, 47)).wrapping_sub(54);
                write_dst(metadata, offset, dst_index, value);
            }
            0x80 => {
                let value = current.wrapping_sub(read_src(metadata, 54)).wrapping_sub(33);
                write_dst(metadata, offset, dst_index, value);
            }
            0x81 => {
                let value = current.wrapping_sub(read_src(metadata, 33)).wrapping_sub(96);
                write_dst(metadata, offset, dst_index, value);
            }
            0x82 => {
                let new_index = ((read_src(metadata, 96) as u32)
                    .wrapping_add(1662247331) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0x83 => {
                let value = current ^ read_src(metadata, 163) ^ 0xDA;
                write_dst(metadata, offset, dst_index, value);
            }
            0x84 => {
                let value = current ^ read_src(metadata, 218) ^ 0x35;
                write_dst(metadata, offset, dst_index, value);
            }
            0x85 => {
                let new_index = ((read_src(metadata, 53) as u32)
                    .wrapping_add(16618276) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index);
                write_dst(metadata, offset, dst_index, value);
                write_dst(metadata, offset, new_index, current);
            }
            0x86 => {
                let value = current.wrapping_sub(read_src(metadata, 36)).wrapping_sub(87);
                write_dst(metadata, offset, dst_index, value);
            }
            0x87 => {
                let new_index = ((read_src(metadata, 87) as u32)
                    .wrapping_sub(968336706) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index);
                write_dst(metadata, offset, dst_index, value);
                write_dst(metadata, offset, new_index, current);
            }
            0x88 => {
                let new_index = ((read_src(metadata, 190) as u32)
                    .wrapping_sub(173930871) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index);
                write_dst(metadata, offset, dst_index, value);
                write_dst(metadata, offset, new_index, current);
            }
            0x89 => {
                let value = current.wrapping_sub(read_src(metadata, 137)).wrapping_sub(40);
                write_dst(metadata, offset, dst_index, value);
            }
            0x8A => {
                let value = current.wrapping_sub(read_src(metadata, 40)).wrapping_sub(75);
                write_dst(metadata, offset, dst_index, value);
            }
            0x8B => {
                let value = current ^ read_src(metadata, 75) ^ 0xE2;
                write_dst(metadata, offset, dst_index, value);
            }
            0x8C => {
                let value = current ^ read_src(metadata, 226) ^ 0x1D;
                write_dst(metadata, offset, dst_index, value);
            }
            0x8D => {
                let value = current ^ read_src(metadata, 29) ^ 0x6C;
                write_dst(metadata, offset, dst_index, value);
            }
            0x8E => {
                let value = current.wrapping_sub(read_src(metadata, 108)).wrapping_sub(127);
                write_dst(metadata, offset, dst_index, value);
            }
            0x8F => {
                let value = current.wrapping_sub(read_src(metadata, 127)).wrapping_sub(70);
                write_dst(metadata, offset, dst_index, value);
            }
            0x90 => {
                let rotate = (read_src(metadata, 70).wrapping_add(1)) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0x91 => {
                let value = current.wrapping_sub(read_src(metadata, 241)).wrapping_add(16);
                write_dst(metadata, offset, dst_index, value);
            }
            0x92 => {
                let new_index = ((read_src(metadata, 240) as u32)
                    .wrapping_sub(923717133) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0x93 => {
                let value = current.wrapping_sub(read_src(metadata, 243)).wrapping_add(22);
                write_dst(metadata, offset, dst_index, value);
            }
            0x94 => {
                let rotate = (read_src(metadata, 234).wrapping_sub(3)) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0x95 => {
                let value = current ^ read_src(metadata, 5) ^ 0xB4;
                write_dst(metadata, offset, dst_index, value);
            }
            0x96 => {
                let new_index = ((read_src(metadata, 180) as u32)
                    .wrapping_sub(2055283033) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0x97 => {
                let value = current ^ read_src(metadata, 167) ^ 0xCE;
                write_dst(metadata, offset, dst_index, value);
            }
            0x98 => {
                let rotate = (read_src(metadata, 206).wrapping_add(1)) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0x99 => {
                let value = current ^ read_src(metadata, 89) ^ 0xB8;
                write_dst(metadata, offset, dst_index, value);
            }
            0x9A => {
                let new_index = ((read_src(metadata, 184) as u32)
                    .wrapping_sub(543767653) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0x9B => {
                let value = current ^ read_src(metadata, 155) ^ 0xF2;
                write_dst(metadata, offset, dst_index, value);
            }
            0x9C => {
                let value = current.wrapping_sub(read_src(metadata, 242)).wrapping_add(19);
                write_dst(metadata, offset, dst_index, value);
            }
            0x9D => {
                let new_index = ((read_src(metadata, 237) as u32)
                    .wrapping_sub(1077518852) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index);
                write_dst(metadata, offset, dst_index, value);
                write_dst(metadata, offset, new_index, current);
            }
            0x9E => {
                let new_index = ((read_src(metadata, 252) as u32)
                    .wrapping_sub(1950452529) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0x9F => {
                let new_index = ((read_src(metadata, 207) as u32)
                    .wrapping_add(1381973078) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0xA0 => {
                let value = current.wrapping_sub(read_src(metadata, 86)).wrapping_add(63);
                write_dst(metadata, offset, dst_index, value);
            }
            0xA1 => {
                let rotate = read_src(metadata, 193) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0xA2 => {
                let new_index = ((read_src(metadata, 128) as u32)
                    .wrapping_sub(763771325) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index);
                write_dst(metadata, offset, dst_index, value);
                write_dst(metadata, offset, new_index, current);
            }
            0xA3 => {
                let new_index = ((read_src(metadata, 67) as u32)
                    .wrapping_add(875304954) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0xA4 => {
                let new_index = ((read_src(metadata, 250) as u32)
                    .wrapping_add(1643036373) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0xA5 => {
                let new_index = ((read_src(metadata, 213) as u32)
                    .wrapping_sub(2121664956) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0xA6 => {
                let value = current.wrapping_sub(read_src(metadata, 68)).wrapping_add(9);
                write_dst(metadata, offset, dst_index, value);
            }
            0xA7 => {
                let rotate = (read_src(metadata, 247).wrapping_sub(2)) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0xA8 => {
                let new_index = ((read_src(metadata, 222) as u32)
                    .wrapping_sub(1730342359) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0xA9 => {
                let value = current ^ read_src(metadata, 41) ^ 0x48;
                write_dst(metadata, offset, dst_index, value);
            }
            0xAA => {
                let new_index = ((read_src(metadata, 72) as u32)
                    .wrapping_add(1051318763) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0xAB => {
                let rotate = (read_src(metadata, 235).wrapping_add(2)) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0xAC => {
                let new_index = ((read_src(metadata, 2) as u32)
                    .wrapping_sub(117723203) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index);
                write_dst(metadata, offset, dst_index, value);
                write_dst(metadata, offset, new_index, current);
            }
            0xAD => {
                let value = current ^ read_src(metadata, 189) ^ 0x8C;
                write_dst(metadata, offset, dst_index, value);
            }
            0xAE => {
                let new_index = ((read_src(metadata, 140) as u32)
                    .wrapping_sub(512654305) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0xAF => {
                let value = current ^ read_src(metadata, 31) ^ 0x66;
                write_dst(metadata, offset, dst_index, value);
            }
            0xB0 => {
                let new_index = ((read_src(metadata, 102) as u32)
                    .wrapping_sub(1370109039) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0xB1 => {
                let rotate = read_src(metadata, 145) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0xB2 => {
                let value = current.wrapping_sub(read_src(metadata, 16)).wrapping_add(109);
                write_dst(metadata, offset, dst_index, value);
            }
            0xB3 => {
                let value = current.wrapping_sub(read_src(metadata, 147)).wrapping_sub(10);
                write_dst(metadata, offset, dst_index, value);
            }
            0xB4 => {
                let new_index = ((read_src(metadata, 10) as u32)
                    .wrapping_sub(189343323) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index);
                write_dst(metadata, offset, dst_index, value);
                write_dst(metadata, offset, new_index, current);
            }
            0xB5 => {
                let value = current ^ read_src(metadata, 165) ^ 0xD4;
                write_dst(metadata, offset, dst_index, value);
            }
            0xB6 => {
                let new_index = ((read_src(metadata, 212) as u32)
                    .wrapping_add(745291079) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index);
                write_dst(metadata, offset, dst_index, value);
                write_dst(metadata, offset, new_index, current);
            }
            0xB7 => {
                let value = current ^ read_src(metadata, 71) ^ 0xEE;
                write_dst(metadata, offset, dst_index, value);
            }
            0xB8 => {
                let new_index = ((read_src(metadata, 238) as u32)
                    .wrapping_sub(675377671) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0xB9 => {
                let new_index = ((read_src(metadata, 249) as u32)
                    .wrapping_sub(1064560424) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index);
                write_dst(metadata, offset, dst_index, value);
                write_dst(metadata, offset, new_index, current);
            }
            0xBA => {
                let rotate = (read_src(metadata, 216).wrapping_add(3)) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0xBB => {
                let new_index = ((read_src(metadata, 59) as u32)
                    .wrapping_sub(640930286) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index);
                write_dst(metadata, offset, dst_index, value);
                write_dst(metadata, offset, new_index, current);
            }
            0xBC => {
                let value = current ^ read_src(metadata, 18) ^ 0x8D;
                write_dst(metadata, offset, dst_index, value);
            }
            0xBD => {
                let new_index = ((read_src(metadata, 141) as u32)
                    .wrapping_sub(188449508) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index);
                write_dst(metadata, offset, dst_index, value);
                write_dst(metadata, offset, new_index, current);
            }
            0xBE => {
                let value = current ^ read_src(metadata, 28) ^ 0x6F;
                write_dst(metadata, offset, dst_index, value);
            }
            0xBF => {
                let value = current ^ read_src(metadata, 111) ^ 0x76;
                write_dst(metadata, offset, dst_index, value);
            }
            0xC0 => {
                let value = current ^ read_src(metadata, 118) ^ 0x61;
                write_dst(metadata, offset, dst_index, value);
            }
            0xC1 => {
                let new_index = ((read_src(metadata, 97) as u32)
                    .wrapping_sub(1381140832) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0xC2 => {
                let new_index = ((read_src(metadata, 160) as u32)
                    .wrapping_add(1853930211) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0xC3 => {
                let rotate = (read_src(metadata, 227).wrapping_add(2)) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0xC4 => {
                let value = current ^ read_src(metadata, 26) ^ 0x75;
                write_dst(metadata, offset, dst_index, value);
            }
            0xC5 => {
                let rotate = (read_src(metadata, 117).wrapping_sub(4)) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0xC6 => {
                let value = current.wrapping_sub(read_src(metadata, 100)).wrapping_add(105);
                write_dst(metadata, offset, dst_index, value);
            }
            0xC7 => {
                let value = current ^ read_src(metadata, 151) ^ 0xFE;
                write_dst(metadata, offset, dst_index, value);
            }
            0xC8 => {
                let value = current ^ read_src(metadata, 254) ^ 0xC9;
                write_dst(metadata, offset, dst_index, value);
            }
            0xC9 => {
                let rotate = read_src(metadata, 201) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0xCA => {
                let value = current.wrapping_sub(read_src(metadata, 104)).wrapping_add(117);
                write_dst(metadata, offset, dst_index, value);
            }
            0xCB => {
                let value = current.wrapping_sub(read_src(metadata, 139)).wrapping_sub(34);
                write_dst(metadata, offset, dst_index, value);
            }
            0xCC => {
                let rotate = (read_src(metadata, 34).wrapping_sub(3)) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0xCD => {
                let new_index = ((read_src(metadata, 93) as u32)
                    .wrapping_add(1168804524) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index);
                write_dst(metadata, offset, dst_index, value);
                write_dst(metadata, offset, new_index, current);
            }
            0xCE => {
                let new_index = ((read_src(metadata, 172) as u32)
                    .wrapping_add(469806783) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index);
                write_dst(metadata, offset, dst_index, value);
                write_dst(metadata, offset, new_index, current);
            }
            0xCF => {
                let new_index = ((read_src(metadata, 191) as u32)
                    .wrapping_sub(422818170) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0xD0 => {
                let new_index = ((read_src(metadata, 134) as u32)
                    .wrapping_add(2083474225) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index);
                write_dst(metadata, offset, dst_index, value);
                write_dst(metadata, offset, new_index, current);
            }
            0xD1 => {
                let rotate = read_src(metadata, 49) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0xD2 => {
                let new_index = ((read_src(metadata, 48) as u32)
                    .wrapping_add(261692211) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0xD3 => {
                let value = current.wrapping_sub(read_src(metadata, 51)).wrapping_sub(42);
                write_dst(metadata, offset, dst_index, value);
            }
            0xD4 => {
                let value = current ^ read_src(metadata, 42) ^ 0x45;
                write_dst(metadata, offset, dst_index, value);
            }
            0xD5 => {
                let value = current ^ read_src(metadata, 69) ^ 0xF4;
                write_dst(metadata, offset, dst_index, value);
            }
            0xD6 => {
                let value = current.wrapping_sub(read_src(metadata, 244)).wrapping_add(25);
                write_dst(metadata, offset, dst_index, value);
            }
            0xD7 => {
                let value = current ^ read_src(metadata, 231) ^ 0x0E;
                write_dst(metadata, offset, dst_index, value);
            }
            0xD8 => {
                let new_index = ((read_src(metadata, 14) as u32)
                    .wrapping_sub(993889895) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0xD9 => {
                let new_index = ((read_src(metadata, 153) as u32)
                    .wrapping_sub(1395200520) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0xDA => {
                let rotate = (read_src(metadata, 248).wrapping_add(3)) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0xDB => {
                let value = current ^ read_src(metadata, 219) ^ 0x32;
                write_dst(metadata, offset, dst_index, value);
            }
            0xDC => {
                let value = current.wrapping_sub(read_src(metadata, 50)).wrapping_sub(45);
                write_dst(metadata, offset, dst_index, value);
            }
            0xDD => {
                let value = current.wrapping_sub(read_src(metadata, 45)).wrapping_sub(60);
                write_dst(metadata, offset, dst_index, value);
            }
            0xDE => {
                let new_index = ((read_src(metadata, 60) as u32)
                    .wrapping_add(1574357519) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0xDF => {
                let rotate = (read_src(metadata, 15).wrapping_sub(2)) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0xE0 => {
                let value = current.wrapping_sub(read_src(metadata, 150)).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, value);
            }
            0xE1 => {
                let value = current.wrapping_sub(read_src(metadata, 1)).wrapping_add(64);
                write_dst(metadata, offset, dst_index, value);
            }
            0xE2 => {
                let rotate = (read_src(metadata, 192).wrapping_add(3)) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0xE3 => {
                let value = current ^ read_src(metadata, 131) ^ 0x3A;
                write_dst(metadata, offset, dst_index, value);
            }
            0xE4 => {
                let new_index = ((read_src(metadata, 58) as u32)
                    .wrapping_sub(1979743723) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0xE5 => {
                let rotate = (read_src(metadata, 21).wrapping_sub(4)) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0xE6 => {
                let new_index = ((read_src(metadata, 132) as u32)
                    .wrapping_sub(1364743881) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0xE7 => {
                let value = current.wrapping_sub(read_src(metadata, 55)).wrapping_sub(30);
                write_dst(metadata, offset, dst_index, value);
            }
            0xE8 => {
                let new_index = ((read_src(metadata, 30) as u32)
                    .wrapping_add(1072617833) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0xE9 => {
                let value = current.wrapping_sub(read_src(metadata, 105)).wrapping_add(120);
                write_dst(metadata, offset, dst_index, value);
            }
            0xEA => {
                let value = current ^ read_src(metadata, 136) ^ 0x2B;
                write_dst(metadata, offset, dst_index, value);
            }
            0xEB => {
                let new_index = ((read_src(metadata, 43) as u32)
                    .wrapping_add(1227585858) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index);
                write_dst(metadata, offset, dst_index, value);
                write_dst(metadata, offset, new_index, current);
            }
            0xEC => {
                let new_index = ((read_src(metadata, 66) as u32)
                    .wrapping_add(480230141) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0xED => {
                let new_index = ((read_src(metadata, 253) as u32)
                    .wrapping_add(1223270860) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0xEE => {
                let new_index = ((read_src(metadata, 204) as u32)
                    .wrapping_add(432531807) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index);
                write_dst(metadata, offset, dst_index, value);
                write_dst(metadata, offset, new_index, current);
            }
            0xEF => {
                let new_index = ((read_src(metadata, 95) as u32)
                    .wrapping_sub(1997988186) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0xF0 => {
                let value = current.wrapping_sub(read_src(metadata, 166)).wrapping_add(47);
                write_dst(metadata, offset, dst_index, value);
            }
            0xF1 => {
                let value = current ^ read_src(metadata, 209) ^ 0x50;
                write_dst(metadata, offset, dst_index, value);
            }
            0xF2 => {
                let new_index = ((read_src(metadata, 80) as u32)
                    .wrapping_add(592750547) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index);
                write_dst(metadata, offset, dst_index, value);
                write_dst(metadata, offset, new_index, current);
            }
            0xF3 => {
                let value = current ^ read_src(metadata, 211) ^ 0x4A;
                write_dst(metadata, offset, dst_index, value);
            }
            0xF4 => {
                let value = current.wrapping_sub(read_src(metadata, 74)).wrapping_add(27);
                write_dst(metadata, offset, dst_index, value);
            }
            0xF5 => {
                let value = current.wrapping_sub(read_src(metadata, 229)).wrapping_sub(20);
                write_dst(metadata, offset, dst_index, value);
            }
            0xF6 => {
                let new_index = ((read_src(metadata, 20) as u32)
                    .wrapping_sub(34788729) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index);
                write_dst(metadata, offset, dst_index, value);
                write_dst(metadata, offset, new_index, current);
            }
            0xF7 => {
                let value = current.wrapping_sub(read_src(metadata, 135)).wrapping_sub(46);
                write_dst(metadata, offset, dst_index, value);
            }
            0xF8 => {
                let rotate = (read_src(metadata, 46).wrapping_add(1)) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0xF9 => {
                let value = current.wrapping_sub(read_src(metadata, 57)).wrapping_sub(24);
                write_dst(metadata, offset, dst_index, value);
            }
            0xFA => {
                let new_index = ((read_src(metadata, 24) as u32)
                    .wrapping_add(1716700539) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index);
                write_dst(metadata, offset, dst_index, value);
                write_dst(metadata, offset, new_index, current);
            }
            0xFB => {
                let new_index = ((read_src(metadata, 123) as u32)
                    .wrapping_add(437516882) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index).wrapping_sub(1);
                write_dst(metadata, offset, dst_index, current.wrapping_sub(value));
                write_dst(metadata, offset, new_index, value);
            }
            0xFC => {
                let value = current ^ read_src(metadata, 82) ^ 0xCD;
                write_dst(metadata, offset, dst_index, value);
            }
            0xFD => {
                let value = current ^ read_src(metadata, 205) ^ 0x5C;
                write_dst(metadata, offset, dst_index, value);
            }
            0xFE => {
                let rotate = (read_src(metadata, 92).wrapping_sub(1)) & 7;
                let value = current.rotate_right(rotate as u32);
                write_dst(metadata, offset, dst_index, value);
            }
            0xFF => {
                let new_index = ((read_src(metadata, 175) as u32)
                    .wrapping_sub(1447103306) % block_size) as usize;
                let value = read_dst(metadata, offset, new_index);
                write_dst(metadata, offset, dst_index, value);
                write_dst(metadata, offset, new_index, current);
            }
            #[allow(unreachable_patterns)]
            _ => panic!("This should never happen, byte value must be 0x00-0xFF"),
        }
        i += 1;
    }
}
