mod check;
mod findings;
mod fix;
mod fvscan;
mod hfdm_cmd;
mod hfdm_report;
mod map;
mod payload;

use anyhow::Result;
use clap::{Args, Parser, Subcommand};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    name = "kurisu-fvcheck",
    about = "Consistency checker for KURISU 32MB firmware payloads and Insyde wrappers"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Args, Clone)]
struct PayloadArgs {
    #[arg(long, value_parser = payload::parse_hex_usize, value_name = "OFF")]
    payload_offset: Option<usize>,
    #[arg(
        long,
        default_value = "0x2000000",
        value_parser = payload::parse_hex_usize,
        value_name = "LEN"
    )]
    payload_len: usize,
}

#[derive(Subcommand)]
enum Cmd {
    /// Check FV/FFS/section/HFDM consistency with exact offsets.
    Check {
        image: PathBuf,
        #[command(flatten)]
        payload: PayloadArgs,
        #[arg(
            long,
            default_value = "0x1800000",
            value_parser = payload::parse_hex_usize,
            value_name = "LEN"
        )]
        max_inner: usize,
        #[arg(long)]
        json: bool,
    },
    /// Print FV ranges, used/declared ranges, and free gaps.
    Map {
        image: PathBuf,
        #[command(flatten)]
        payload: PayloadArgs,
    },
    /// Verify or update HFDM, optionally extending one entry to cover a range.
    Hfdm {
        image: PathBuf,
        #[arg(long, conflicts_with = "update")]
        verify: bool,
        #[arg(long)]
        update: bool,
        #[arg(
            long,
            value_parser = parse_cover,
            value_name = "START:LEN",
            conflicts_with = "verify"
        )]
        cover: Option<(usize, usize)>,
        #[arg(short, long)]
        out: Option<PathBuf>,
        #[command(flatten)]
        payload: PayloadArgs,
    },
    /// Apply safe structural fixes (HFDM, uncompressed FV headers only).
    Fix {
        image: PathBuf,
        #[arg(short, long)]
        out: PathBuf,
        #[arg(
            long,
            default_value = "0x1800000",
            value_parser = payload::parse_hex_usize,
            value_name = "LEN"
        )]
        max_inner: usize,
        #[command(flatten)]
        payload: PayloadArgs,
    },
    /// Extract the raw 32 MiB SPI flash image from an Insyde capsule (after 24-byte $_IFLASH_BIOSIMG header)
    /// and verify HFDM @ 0x1054000 and _FVH @ 0x107D028.
    ExtractSpi {
        image: PathBuf,
        #[arg(short, long)]
        out: PathBuf,
        #[command(flatten)]
        payload: PayloadArgs,
    },
}

fn parse_cover(s: &str) -> std::result::Result<(usize, usize), String> {
    let (a, b) = s
        .split_once(':')
        .ok_or_else(|| format!("cover must be START:LEN, got {}", s))?;
    let start = payload::parse_hex_usize(a)?;
    let len = payload::parse_hex_usize(b)?;
    if len == 0 {
        return Err("cover length must be greater than zero".to_string());
    }
    Ok((start, len))
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("error: {:#}", e);
            ExitCode::from(2)
        }
    }
}

fn run() -> Result<u8> {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Check {
            image,
            payload,
            max_inner,
            json,
        } => check::run(
            &image,
            payload.payload_offset,
            payload.payload_len,
            max_inner,
            json,
        ),
        Cmd::Map { image, payload } => {
            map::run(&image, payload.payload_offset, payload.payload_len)
        }
        Cmd::Hfdm {
            image,
            verify,
            update,
            cover,
            out,
            payload,
        } => hfdm_cmd::run(
            &image,
            verify,
            update,
            cover,
            out.as_deref(),
            payload.payload_offset,
            payload.payload_len,
        ),
        Cmd::Fix {
            image,
            out,
            max_inner,
            payload,
        } => fix::run(
            &image,
            &out,
            payload.payload_offset,
            payload.payload_len,
            max_inner,
        ),
        Cmd::ExtractSpi {
            image,
            out,
            payload,
        } => {
            let loaded = payload::load(&image, payload.payload_offset, payload.payload_len)?;
            let spi = loaded.payload();
            payload::verify_spi_markers(spi)?;
            std::fs::write(&out, spi)?;
            println!(
                "extracted 32 MiB SPI image [0x{:X}..0x{:X}] ({} bytes) -> {} (HFDM@0x{:X}=OK, _FVH@0x{:X}=OK)",
                loaded.offset,
                loaded.offset + loaded.len,
                spi.len(),
                out.display(),
                payload::HFDM_OFF,
                payload::FV1_OFF + 0x28
            );
            Ok(0)
        }
    }
}
