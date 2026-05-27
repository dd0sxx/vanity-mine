use rayon::prelude::*;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;
use tiny_keccak::{Hasher, Keccak};

const CREATE3_FACTORY: [u8; 20] = hex_literal(b"2Dfcc7415D89af828cbef005F0d072D8b3F23183");
const DEPLOYER: [u8; 20] = hex_literal(b"941327E206b8d8cfe1014A8A95B05E1536dFD00d");

const fn hex_literal(hex: &[u8]) -> [u8; 20] {
    let mut result = [0u8; 20];
    let mut i = 0;
    while i < 20 {
        let hi = hex_char(hex[i * 2]);
        let lo = hex_char(hex[i * 2 + 1]);
        result[i] = (hi << 4) | lo;
        i += 1;
    }
    result
}

const fn hex_char(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        b'A'..=b'F' => c - b'A' + 10,
        _ => panic!("invalid hex"),
    }
}

#[inline(always)]
fn keccak256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Keccak::v256();
    let mut output = [0u8; 32];
    hasher.update(data);
    hasher.finalize(&mut output);
    output
}

fn proxy_bytecode_hash() -> [u8; 32] {
    keccak256(&[0x67, 0x36, 0x3d, 0x3d, 0x37, 0x36, 0x3d, 0x34, 0xf0, 0x3d, 0x52, 0x60, 0x08, 0x60, 0x18, 0xf3])
}

/// Check if first 2 bytes match A041
#[inline(always)]
fn matches_prefix(addr: &[u8; 20]) -> bool {
    addr[0] == 0xA0 && addr[1] == 0x41
}

/// Compute the deployed CREATE3 address from a raw salt suffix (appended to "-proxy"/"-impl"/"-lens")
/// salt_base: the DEPLOY_SALT string bytes
/// suffix: "-proxy", "-impl", or "-lens"
#[inline(always)]
fn compute_address(salt_base: &[u8], suffix: &[u8], proxy_code_hash: &[u8; 32]) -> [u8; 20] {
    // salt = keccak256(saltBase + suffix)
    let mut salt_input = [0u8; 40]; // max: 24 (hex salt) + 6 ("-proxy") = 30
    let total = salt_base.len() + suffix.len();
    salt_input[..salt_base.len()].copy_from_slice(salt_base);
    salt_input[salt_base.len()..total].copy_from_slice(suffix);
    let salt = keccak256(&salt_input[..total]);

    // namespacedSalt = keccak256(deployer + salt)
    let mut ns_input = [0u8; 52];
    ns_input[..20].copy_from_slice(&DEPLOYER);
    ns_input[20..].copy_from_slice(&salt);
    let namespaced_salt = keccak256(&ns_input);

    // proxyAddr = CREATE2
    let mut create2_input = [0u8; 85];
    create2_input[0] = 0xff;
    create2_input[1..21].copy_from_slice(&CREATE3_FACTORY);
    create2_input[21..53].copy_from_slice(&namespaced_salt);
    create2_input[53..85].copy_from_slice(proxy_code_hash);
    let create2_hash = keccak256(&create2_input);

    // deployed = CREATE(proxy, nonce=1)
    let mut create_input = [0u8; 23];
    create_input[0] = 0xd6;
    create_input[1] = 0x94;
    create_input[2..22].copy_from_slice(&create2_hash[12..32]);
    create_input[22] = 0x01;
    let create_hash = keccak256(&create_input);

    let mut deployed = [0u8; 20];
    deployed.copy_from_slice(&create_hash[12..32]);
    deployed
}

/// Write u64 as hex into a fixed 16-byte buffer (zero-padded)
#[inline(always)]
fn write_hex(buf: &mut [u8; 16], n: u64) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let bytes = n.to_be_bytes();
    let mut j = 0;
    for &b in &bytes {
        buf[j] = HEX[(b >> 4) as usize];
        buf[j + 1] = HEX[(b & 0xf) as usize];
        j += 2;
    }
}

fn main() {
    let proxy_code_hash = proxy_bytecode_hash();
    let found = Arc::new(AtomicBool::new(false));
    let total_tried = Arc::new(AtomicU64::new(0));
    let start_time = Instant::now();

    println!("Mining for PROXY=A041, IMPL=A..., LENS=A...");
    println!("Deployer: 0x{}", hex::encode(DEPLOYER));
    println!("Factory:  0x{}", hex::encode(CREATE3_FACTORY));
    println!();

    let num_threads = rayon::current_num_threads();
    println!("Using {} threads", num_threads);
    println!("Expected attempts: ~16.7M (should take a few seconds)");
    println!();

    // Use chunks for parallel work distribution
    // Each chunk is 2M iterations — no atomics inside the hot loop
    let chunk_size: u64 = 2_000_000;
    let total_chunks: u64 = 10_000_000; // 20 trillion total search space

    (0u64..total_chunks).into_par_iter().for_each(|chunk_idx| {
        if found.load(Ordering::Relaxed) {
            return;
        }

        let base = chunk_idx * chunk_size;

        // Fixed-length salt: "v4-" (3) + 16 hex chars = 19 bytes
        // Keeps keccak input constant size for better performance
        let mut salt_buf = [0u8; 19];
        salt_buf[0] = b'v';
        salt_buf[1] = b'4';
        salt_buf[2] = b'-';
        let mut hex_buf = [0u8; 16];

        for i in 0..chunk_size {
            let n = base + i;
            write_hex(&mut hex_buf, n);
            salt_buf[3..19].copy_from_slice(&hex_buf);

            // Check proxy address first (most selective: A041 = 1/65536)
            let proxy_addr = compute_address(&salt_buf, b"-proxy", &proxy_code_hash);
            if !matches_prefix(&proxy_addr) {
                continue;
            }

            // Proxy matches A041 — now check impl starts with 0xA_
            let impl_addr = compute_address(&salt_buf, b"-impl", &proxy_code_hash);
            if (impl_addr[0] >> 4) != 0x0A {
                continue;
            }

            // Impl matches — now check lens starts with 0xA_
            let lens_addr = compute_address(&salt_buf, b"-lens", &proxy_code_hash);
            if (lens_addr[0] >> 4) != 0x0A {
                continue;
            }

            // ALL THREE MATCH!
            found.store(true, Ordering::Relaxed);
            let salt_str = std::str::from_utf8(&salt_buf).unwrap();
            let elapsed = start_time.elapsed().as_secs();
            println!("\n=== FOUND! ===");
            println!("DEPLOY_SALT=\"{}\"", salt_str);
            println!("Proxy: 0x{}", hex::encode(proxy_addr));
            println!("Impl:  0x{}", hex::encode(impl_addr));
            println!("Lens:  0x{}", hex::encode(lens_addr));
            println!("Found after {}s", elapsed);
            return;
        }

        // Update progress once per chunk (no contention in hot loop)
        let tried = total_tried.fetch_add(chunk_size, Ordering::Relaxed) + chunk_size;
        if tried % 500_000_000 < chunk_size {
            let elapsed = start_time.elapsed().as_secs_f64();
            let rate = tried as f64 / elapsed / 1_000_000.0;
            eprintln!(
                "Tried {:.1}B salts in {:.0}s ({:.1}M/s)",
                tried as f64 / 1e9,
                elapsed,
                rate,
            );
        }
    });

    if !found.load(Ordering::Relaxed) {
        println!("No match found in search range");
    }
}

fn prefix_name(b: u8) -> &'static str {
    match b {
        0x41 => "41",
        0x51 => "51",
        0x71 => "71",
        _ => "??",
    }
}
