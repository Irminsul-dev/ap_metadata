mod decrypt;

use std::fs;
use std::path::PathBuf;
use clap::Parser;
use decrypt::{decrypt_blockly, check_decryption_result};

// CLI
#[derive(Parser, Clone)]
#[clap(author, version, about, long_about = None)]
struct Cli {
    #[clap(short, long, help = "The path of the `global-metadata.dat` file")]
    input: PathBuf,
    #[clap(short, long, default_value = "./global-metadata-decrypted.dat", help = "The output path of the decrypted file")]
    output: PathBuf,
}

// Block size in bytes, 0x40 = 64 bytes
const BLOCK_SIZE: u32 = 0x40;

fn main() -> anyhow::Result<()> {
    // Init logging
    #[cfg(windows)]
    ansi_term::enable_ansi_support().unwrap();
    tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .without_time()
        .with_target(false)
        .with_level(true)
        .init();

    // Parse CLI
    let Cli { input, output } = Cli::parse();

    // Read global metadata
    let mut metadata = fs::read(input)?;
    if metadata.len() == 0 {
        tracing::error!("File is empty");
        return Ok(());
    }
    if metadata.len() % 4 != 0 {
        tracing::error!("File length cannot be aligned to bytes");
        return Ok(());
    }
    tracing::info!("Metadata Size: 0x{:x}", metadata.len());

    // Check magic
    let magic = u32::from_le_bytes(metadata[0..4].try_into()?);
    if magic != 0x1357FEDA {
        tracing::error!("Magic doesn't equal to 0x1357FEDA");
        return Ok(());
    }
    tracing::info!("File Magic: 0x{:x}", magic);

    // Check crypt data length
    let length = u32::from_le_bytes(metadata[4..8].try_into()?);
    if length == 0 {
        tracing::error!("Crypt Data Length is 0");
    }
    tracing::info!("Crypt Data Length: 0x{:x}, Starting Decrypt...", length);

    // Decrypt data blockly
    let mut offset = 0;
    let mut loop_count = 0;
    let key = metadata[0x108..0x108 + 0x40].to_vec();
    while offset < length {
        // Get block size
        loop_count = loop_count + 1;
        let block_size = std::cmp::min(BLOCK_SIZE, length - offset);
        tracing::debug!("Decrypting Block {}, Size: {}", loop_count, block_size);

        // Decrypt block
        decrypt_blockly(&key, &mut metadata, offset, block_size);

        // To the next block
        offset += BLOCK_SIZE;
    }

    // Check decryption result
    if !check_decryption_result(&metadata) {
        tracing::error!("Decryption result is invalid");
        return Ok(());
    }
    tracing::info!("Decryption result is valid");

    // Write decrypted data to a file
    fs::write(output.clone(), &metadata[0x150..])?;
    tracing::info!("File saved to {}", output.display());

    Ok(())
}
