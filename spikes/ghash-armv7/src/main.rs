#![cfg_attr(
    target_arch = "arm",
    feature(
        stdarch_arm_neon_intrinsics,
        arm_target_feature,
        stdarch_arm_feature_detection
    )
)]

mod ghash;

use std::hint::black_box;
use std::time::{Duration, Instant};

use ghash::ghash_ref;
use ghash::karatsuba::Karatsuba;
use ghash::neon::Neon;
use ghash::table4::Table4;

struct Vector {
    name: &'static str,
    h: u128,
    aad: &'static [u8],
    ct: &'static [u8],
    expected: u128,
}

fn hex_u128(text: &str) -> u128 {
    let mut value = 0u128;
    for byte in text.bytes() {
        let digit = match byte {
            b'0'..=b'9' => byte - b'0',
            b'a'..=b'f' => byte - b'a' + 10,
            b'A'..=b'F' => byte - b'A' + 10,
            _ => continue,
        };
        value = (value << 4) | digit as u128;
    }
    value
}

fn hex_bytes(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text
        .bytes()
        .filter(|byte| byte.is_ascii_hexdigit())
        .collect();
    digits
        .chunks(2)
        .map(|pair| {
            let hi = (pair[0] as char).to_digit(16).unwrap() as u8;
            let lo = (pair[1] as char).to_digit(16).unwrap() as u8;
            (hi << 4) | lo
        })
        .collect()
}

fn vectors() -> Vec<Vector> {
    vec![
        Vector {
            name: "NIST empty (no aad, no ct)",
            h: hex_u128("66e94bd4ef8a2c3b884cfa59ca342b2e"),
            aad: &[],
            ct: &[],
            expected: 0,
        },
        Vector {
            name: "NIST one block (no aad)",
            h: hex_u128("66e94bd4ef8a2c3b884cfa59ca342b2e"),
            aad: &[],
            ct: Box::leak(hex_bytes("0388dace60b6a392f328c2b971b2fe78").into_boxed_slice()),
            expected: hex_u128("f38cbb1ad69223dcc3457ae5b6b0f885"),
        },
        Vector {
            name: "NIST 64B ct, no aad",
            h: hex_u128("b83b533708bf535d0aa6e52980d53b78"),
            aad: &[],
            ct: Box::leak(
                hex_bytes(
                    "42831ec2217774244b7221b784d0d49c\
                     e3aa212f2c02a4e035c17e2329aca12e\
                     21d514b25466931c7d8f6a5aac84aa05\
                     1ba30b396a0aac973d58e091473f5985",
                )
                .into_boxed_slice(),
            ),
            expected: hex_u128("7f1b32b81b820d02614f8895ac1d4eac"),
        },
        Vector {
            name: "NIST 60B ct + 20B aad",
            h: hex_u128("b83b533708bf535d0aa6e52980d53b78"),
            aad: Box::leak(
                hex_bytes("feedfacedeadbeeffeedfacedeadbeefabaddad2").into_boxed_slice(),
            ),
            ct: Box::leak(
                hex_bytes(
                    "42831ec2217774244b7221b784d0d49c\
                     e3aa212f2c02a4e035c17e2329aca12e\
                     21d514b25466931c7d8f6a5aac84aa05\
                     1ba30b396a0aac973d58e091",
                )
                .into_boxed_slice(),
            ),
            expected: hex_u128("698e57f70e6ecc7fd9463b7260a9ae5f"),
        },
    ]
}

fn check_vectors() -> bool {
    println!("== NIST SP 800-38D GHASH vectors ==");
    let mut ok = true;
    for vector in vectors() {
        let reference = ghash_ref(vector.h, vector.aad, vector.ct);
        let table = Table4::new(vector.h).ghash(vector.aad, vector.ct);
        let karatsuba = Karatsuba::new(vector.h).ghash(vector.aad, vector.ct);
        let neon = Neon::new(vector.h).ghash(vector.aad, vector.ct);

        let pass = reference == vector.expected
            && table == vector.expected
            && karatsuba == vector.expected
            && neon == vector.expected;

        println!(
            "  {:<32} expected={:032x} ref={:032x} table={:032x} kar={:032x} neon={:032x} {}",
            vector.name,
            vector.expected,
            reference,
            table,
            karatsuba,
            neon,
            if pass { "OK" } else { "FAIL" }
        );
        ok &= pass;
    }
    ok
}

fn xorshift(state: &mut u64) -> u64 {
    let mut x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    x
}

fn fill(data: &mut [u8], seed: &mut u64) {
    for chunk in data.chunks_mut(8) {
        let value = xorshift(seed).to_le_bytes();
        chunk.copy_from_slice(&value[..chunk.len()]);
    }
}

fn check_random() -> bool {
    println!("== cross-check random inputs ==");
    let mut seed = 0x1234_5678_9abc_def1u64;
    let mut ok = true;

    for &len in &[0usize, 1, 15, 16, 17, 63, 64, 65, 127, 128, 129, 1420] {
        let mut ct = vec![0u8; len];
        fill(&mut ct, &mut seed);
        let aad_len = (xorshift(&mut seed) % 40) as usize;
        let mut aad = vec![0u8; aad_len];
        fill(&mut aad, &mut seed);
        let h = {
            let hi = xorshift(&mut seed) as u128;
            let lo = xorshift(&mut seed) as u128;
            (hi << 64) | lo
        };

        let expected = ghash_ref(h, &aad, &ct);
        let table = Table4::new(h).ghash(&aad, &ct);
        let karatsuba = Karatsuba::new(h).ghash(&aad, &ct);
        let neon = Neon::new(h).ghash(&aad, &ct);

        let pass = table == expected && karatsuba == expected && neon == expected;
        if !pass {
            println!(
                "  len={} aad={} h={:032x} expected={:032x} table={:032x} kar={:032x} neon={:032x} FAIL",
                len, aad_len, h, expected, table, karatsuba, neon
            );
        }
        ok &= pass;
    }

    if ok {
        println!("  all random cases match");
    }
    ok
}

fn bench_auto<F>(mut f: F) -> (u64, Duration)
where
    F: FnMut() -> u128,
{
    let mut iterations = 1u64;
    loop {
        let start = Instant::now();
        let mut acc = 0u128;
        for _ in 0..iterations {
            acc ^= f();
        }
        black_box(acc);
        let elapsed = start.elapsed();
        if elapsed >= Duration::from_millis(150) || iterations >= 1 << 24 {
            return (iterations, elapsed);
        }
        iterations = iterations.saturating_mul(2);
    }
}

fn report(name: &str, size: usize, iterations: u64, elapsed: Duration) {
    let bytes = iterations as f64 * size as f64;
    let seconds = elapsed.as_secs_f64();
    let mib = bytes / (1024.0 * 1024.0) / seconds;
    let ns_per_byte = elapsed.as_nanos() as f64 / bytes;
    let ns_per_op = elapsed.as_nanos() as f64 / iterations as f64;
    println!(
        "  {:<10} {:>6} B  {:>10.1} MiB/s  {:>8.3} ns/B  {:>12.1} ns/op  ({} iters)",
        name, size, mib, ns_per_byte, ns_per_op, iterations
    );
}

fn benchmark() {
    println!("== GHASH throughput ==");
    let mut seed = 0xfeed_face_cafe_beefu64;
    let h = {
        let hi = xorshift(&mut seed) as u128;
        let lo = xorshift(&mut seed) as u128;
        (hi << 64) | lo
    };
    let aad: &[u8] = &[];

    for &size in &[64usize, 1420, 8192] {
        let mut data = vec![0u8; size];
        fill(&mut data, &mut seed);

        let expected = ghash_ref(h, aad, &data);
        let table = Table4::new(h);
        let karatsuba = Karatsuba::new(h);
        let neon = Neon::new(h);

        assert_eq!(table.ghash(aad, &data), expected);
        assert_eq!(karatsuba.ghash(aad, &data), expected);
        assert_eq!(neon.ghash(aad, &data), expected);

        println!("  size {} B:", size);
        let (n, d) = bench_auto(|| table.ghash(aad, &data));
        report("table4", size, n, d);
        let (n, d) = bench_auto(|| karatsuba.ghash(aad, &data));
        report("karatsuba", size, n, d);
        let (n, d) = bench_auto(|| neon.ghash(aad, &data));
        report("neon", size, n, d);
    }
}

fn benchmark_setup() {
    println!("== key setup (per key) ==");
    let mut seed = 0x0ddc_0ffe_e15e_beefu64;
    let h = (xorshift(&mut seed) as u128) << 64 | xorshift(&mut seed) as u128;

    let iterations = 2000u64;
    let start = Instant::now();
    for _ in 0..iterations {
        black_box(Table4::new(h));
    }
    let elapsed = start.elapsed();
    println!(
        "  table4     {:>10.1} ns/key  ({} KiB table)",
        elapsed.as_nanos() as f64 / iterations as f64,
        std::mem::size_of::<[[u128; 16]; 32]>() / 1024
    );

    let start = Instant::now();
    for _ in 0..iterations {
        black_box(Karatsuba::new(h));
    }
    let elapsed = start.elapsed();
    println!(
        "  karatsuba  {:>10.1} ns/key",
        elapsed.as_nanos() as f64 / iterations as f64
    );

    let start = Instant::now();
    for _ in 0..iterations {
        black_box(Neon::new(h));
    }
    let elapsed = start.elapsed();
    println!(
        "  neon       {:>10.1} ns/key",
        elapsed.as_nanos() as f64 / iterations as f64
    );
}

fn main() {
    let vectors_ok = check_vectors();
    let random_ok = check_random();
    if !vectors_ok || !random_ok {
        eprintln!("self-check failed");
        std::process::exit(1);
    }

    benchmark();
    benchmark_setup();

    println!("all checks passed");
}
