//! End-to-end integration test spawning the real compiled `resymbol` CLI binary
//! (`ps2 observe`) on a synthetic PS2 EE ELF32 MIPS binary and correlating its
//! emitted JSON observer report against a live ephemeral `127.0.0.1:0` TCP mock
//! PCSX2-Omega GDB RSP server via [`GdbRemoteClient`] + [`TcpTransport`].
//!
//! `resymbol ps2 observe` is strictly an offline static ELF observer by design;
//! this test exercises the real CLI subprocess end-to-end alongside the real
//! loopback TCP GDB handshake that pairs with it in the PCSX2-Omega workflow.
//! Every byte below is synthetic and redistributable.

use resymbol_gdb_remote::protocol::{encode_packet, hex_encode};
use resymbol_gdb_remote::{
    GdbRemoteClient, PS2_EE_GPACKET_BYTES, PS2_EE_TARGET_XML, Ps2EeCoreRegisters, TargetByteOrder,
    TcpTransport, ps2_ee_gpacket_to_registers,
};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::Command;
use std::thread;
use std::time::Duration;

const ELF32_HEADER_SIZE: usize = 52;
const ELF32_PHDR_SIZE: usize = 32;
const CODE_FILE_OFFSET: usize = 0x100;
const CODE_VA: u32 = 0x0010_0000;
const CODE_SIZE: usize = 0x80;
const DATA_FILE_OFFSET: usize = 0x200;
const DATA_VA: u32 = 0x0020_0000;
const DATA_SIZE: usize = 0x80;
const DATA_TARGET_OFFSET: u32 = 0x10;
const DATA_MARKER_WORD: u32 = 0x2468_ace0;

fn cli() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_resymbol"))
}

fn put_u16(buf: &mut [u8], offset: usize, value: u16) {
    buf[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn put_u32(buf: &mut [u8], offset: usize, value: u32) {
    buf[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn encode_i_type(opcode: u32, rs: u32, rt: u32, imm: u16) -> u32 {
    (opcode << 26) | (rs << 21) | (rt << 16) | u32::from(imm)
}

fn encode_special(rs: u32, rt: u32, rd: u32, sa: u32, funct: u32) -> u32 {
    (rs << 21) | (rt << 16) | (rd << 11) | (sa << 6) | funct
}

fn build_synthetic_ps2_ee_elf() -> Vec<u8> {
    let mut bytes = vec![0u8; DATA_FILE_OFFSET + DATA_SIZE];

    // ELF32 little-endian MIPS executable header.
    bytes[..16].copy_from_slice(&[0x7f, b'E', b'L', b'F', 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    put_u16(&mut bytes, 16, 2); // ET_EXEC
    put_u16(&mut bytes, 18, 8); // EM_MIPS
    put_u32(&mut bytes, 20, 1); // EV_CURRENT
    put_u32(&mut bytes, 24, CODE_VA); // e_entry
    put_u32(&mut bytes, 28, ELF32_HEADER_SIZE as u32); // e_phoff
    put_u32(&mut bytes, 36, 0x2092_4001); // synthetic EE-style e_flags
    put_u16(&mut bytes, 40, ELF32_HEADER_SIZE as u16);
    put_u16(&mut bytes, 42, ELF32_PHDR_SIZE as u16);
    put_u16(&mut bytes, 44, 2); // 2 PT_LOAD segments
    put_u16(&mut bytes, 46, 40);

    let segments = [
        (CODE_FILE_OFFSET, CODE_VA, CODE_SIZE, 5u32), // R-X
        (DATA_FILE_OFFSET, DATA_VA, DATA_SIZE, 6u32), // RW-
    ];
    for (idx, (file_off, va, size, flags)) in segments.into_iter().enumerate() {
        let ph = ELF32_HEADER_SIZE + idx * ELF32_PHDR_SIZE;
        put_u32(&mut bytes, ph, 1); // PT_LOAD
        put_u32(&mut bytes, ph + 4, file_off as u32);
        put_u32(&mut bytes, ph + 8, va);
        put_u32(&mut bytes, ph + 12, va);
        put_u32(&mut bytes, ph + 16, size as u32);
        put_u32(&mut bytes, ph + 20, size as u32);
        put_u32(&mut bytes, ph + 24, flags);
        put_u32(&mut bytes, ph + 28, 0x100);
    }

    // Synthetic R5900 routine:
    //   0x00100000: lui $t0, 0x0020
    //   0x00100004: lw  $t1, 0x10($t0)   <-- observer site targeting 0x00200010
    //   0x00100008: jr  $ra
    //   0x0010000c: nop
    put_u32(
        &mut bytes,
        CODE_FILE_OFFSET,
        encode_i_type(0x0f, 0, 8, (DATA_VA >> 16) as u16),
    );
    put_u32(
        &mut bytes,
        CODE_FILE_OFFSET + 4,
        encode_i_type(0x23, 8, 9, DATA_TARGET_OFFSET as u16),
    );
    put_u32(
        &mut bytes,
        CODE_FILE_OFFSET + 8,
        encode_special(31, 0, 0, 0, 0x08),
    );
    put_u32(&mut bytes, CODE_FILE_OFFSET + 12, 0u32);
    put_u32(
        &mut bytes,
        DATA_FILE_OFFSET + DATA_TARGET_OFFSET as usize,
        DATA_MARKER_WORD,
    );

    bytes
}

fn serve_pcsx2_mock_once(
    mut stream: TcpStream,
    registers: Ps2EeCoreRegisters,
    memory: BTreeMap<u32, u8>,
) -> io::Result<()> {
    stream.set_nodelay(true)?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;

    let mut byte = [0u8; 1];
    loop {
        loop {
            match stream.read(&mut byte) {
                Ok(0) => return Ok(()),
                Ok(_) if byte[0] == b'$' => break,
                Ok(_) => {}
                Err(err) => return Err(err),
            }
        }
        let mut payload = Vec::new();
        let mut checksum: u8 = 0;
        let mut escaped = false;
        loop {
            stream.read_exact(&mut byte)?;
            let b = byte[0];
            if !escaped && b == b'#' {
                break;
            }
            checksum = checksum.wrapping_add(b);
            if escaped {
                payload.push(b ^ 0x20);
                escaped = false;
            } else if b == b'}' {
                escaped = true;
            } else {
                payload.push(b);
            }
        }
        let mut csum_hex = [0u8; 2];
        stream.read_exact(&mut csum_hex)?;
        let expected = u8::from_str_radix(std::str::from_utf8(&csum_hex).unwrap_or(""), 16).ok();
        if expected != Some(checksum) {
            stream.write_all(b"-")?;
            stream.flush()?;
            continue;
        }
        stream.write_all(b"+")?;

        let text = String::from_utf8(payload)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;

        let (reply, close_after) = if text == "qSupported" || text.starts_with("qSupported:") {
            (
                Some(b"PacketSize=1000;qXfer:features:read+".to_vec()),
                false,
            )
        } else if let Some(range) = text.strip_prefix("qXfer:features:read:target.xml:") {
            let xml = PS2_EE_TARGET_XML.as_bytes();
            let reply = match range.split_once(',') {
                Some((o, l)) => match (u64::from_str_radix(o, 16), u64::from_str_radix(l, 16)) {
                    (Ok(off), Ok(len)) if off < xml.len() as u64 && len > 0 => {
                        let start = off as usize;
                        let count = (len as usize).min(0x0fff).min(xml.len() - start);
                        let mut out = Vec::with_capacity(1 + count);
                        out.push(if start + count < xml.len() {
                            b'm'
                        } else {
                            b'l'
                        });
                        out.extend_from_slice(&xml[start..start + count]);
                        out
                    }
                    (Ok(_), Ok(_)) => b"l".to_vec(),
                    _ => b"E01".to_vec(),
                },
                None => b"E01".to_vec(),
            };
            (Some(reply), false)
        } else if text == "?" {
            (Some(b"S05".to_vec()), false)
        } else if matches!(text.as_str(), "Hg0" | "Hc0" | "T1") {
            (Some(b"OK".to_vec()), false)
        } else if text == "g" {
            (Some(hex_encode(&registers.to_gpacket())), false)
        } else if let Some(rest) = text.strip_prefix('m') {
            let reply = match rest.split_once(',') {
                Some((a, l)) => match (u64::from_str_radix(a, 16), u64::from_str_radix(l, 16)) {
                    (Ok(addr), Ok(len))
                        if addr <= u64::from(u32::MAX)
                            && len > 0
                            && len <= 0x800
                            && addr + len <= u64::from(u32::MAX) + 1 =>
                    {
                        let base = addr as u32;
                        let raw: Vec<u8> = (0..len as u32)
                            .map(|off| memory.get(&(base + off)).copied().unwrap_or(0))
                            .collect();
                        hex_encode(&raw)
                    }
                    _ => b"E01".to_vec(),
                },
                None => b"E01".to_vec(),
            };
            (Some(reply), false)
        } else if text == "D" {
            (Some(b"OK".to_vec()), true)
        } else if text == "k" {
            (None, true)
        } else if matches!(text.as_bytes().first(), Some(b'G' | b'P' | b'M' | b'X')) {
            (Some(b"E03".to_vec()), false)
        } else {
            (Some(Vec::new()), false)
        };

        if let Some(payload_bytes) = reply {
            stream.write_all(&encode_packet(&payload_bytes))?;
        }
        stream.flush()?;
        if close_after {
            return Ok(());
        }
    }
}

#[test]
fn resymbol_cli_ps2_observe_correlates_with_live_pcsx2_tcp_loopback() {
    let temp = tempfile::tempdir().expect("create temp dir");
    let elf_path = temp.path().join("synthetic_ee.elf");
    let report_path = temp.path().join("observer_report.json");
    let elf_bytes = build_synthetic_ps2_ee_elf();
    fs::write(&elf_path, &elf_bytes).expect("write synthetic PS2 EE ELF");

    // 1. Spawn the compiled `resymbol` binary (`ps2 observe`).
    let output = Command::new(cli())
        .arg("--safe-mode")
        .arg("ps2")
        .arg("observe")
        .arg("--profile")
        .arg("ps2-ee-r5900-le-core-v1")
        .arg("--output")
        .arg(&report_path)
        .arg(&elf_path)
        .output()
        .expect("spawn resymbol ps2 observe");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "resymbol ps2 observe failed:\nstdout: {stdout}\nstderr: {stderr}"
    );
    assert!(
        stdout.contains("exact R5900 profile: ps2-ee-r5900-le-core-v1"),
        "unexpected stdout: {stdout}"
    );
    assert!(
        stdout.contains("observer sites: 1"),
        "expected 1 observer site in stdout: {stdout}"
    );

    // 2. Verify no-clobber: re-running with the same --output must fail closed.
    let clobber = Command::new(cli())
        .arg("--safe-mode")
        .arg("ps2")
        .arg("observe")
        .arg("--profile")
        .arg("ps2-ee-r5900-le-core-v1")
        .arg("--output")
        .arg(&report_path)
        .arg(&elf_path)
        .output()
        .expect("spawn duplicate resymbol ps2 observe");
    assert!(
        !clobber.status.success(),
        "second ps2 observe to an existing output path must fail closed"
    );

    // 3. Parse the emitted JSON package and extract the observed PC and data target.
    let report_json: Value =
        serde_json::from_str(&fs::read_to_string(&report_path).expect("read observer report JSON"))
            .expect("valid JSON report");
    let payload = &report_json["payload"];
    assert_eq!(
        payload["exact_profile_name"].as_str(),
        Some("ps2-ee-r5900-le-core-v1")
    );
    let sites = payload["observer_sites"]
        .as_array()
        .expect("observer_sites array");
    assert_eq!(sites.len(), 1);
    let observed_pc = sites[0]["instruction_guest_pc"]
        .as_u64()
        .expect("instruction_guest_pc u64");
    let observed_target_va = sites[0]["target_guest_va"]
        .as_u64()
        .expect("target_guest_va u64");
    assert_eq!(observed_pc, u64::from(CODE_VA + 4));
    assert_eq!(observed_target_va, u64::from(DATA_VA + DATA_TARGET_OFFSET));

    // 4. Spin up an in-process ephemeral 127.0.0.1:0 mock PCSX2-Omega GDB server
    //    halted at the exact CLI-discovered observer PC.
    let mut memory = BTreeMap::new();
    for offset in 0..CODE_SIZE {
        memory.insert(
            CODE_VA + offset as u32,
            elf_bytes[CODE_FILE_OFFSET + offset],
        );
    }
    for offset in 0..DATA_SIZE {
        memory.insert(
            DATA_VA + offset as u32,
            elf_bytes[DATA_FILE_OFFSET + offset],
        );
    }
    let mut regs = Ps2EeCoreRegisters {
        pc: u32::try_from(observed_pc).expect("32-bit EE PC"),
        epc: CODE_VA,
        ..Ps2EeCoreRegisters::default()
    };
    regs.gpr[8] = u128::from(DATA_VA);

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback listener");
    let addr = listener.local_addr().expect("listener addr");
    let server = thread::spawn(move || {
        let (stream, _) = listener.accept()?;
        serve_pcsx2_mock_once(stream, regs, memory)
    });

    // 5. Connect over real TCP loopback and verify 9,018-byte target.xml, 708-byte
    //    LE g-packet, PC/instruction/data parity, read-only refusal, and clean D detach.
    let transport = TcpTransport::connect(addr).expect("connect loopback TCP");
    let mut client = GdbRemoteClient::new(transport).with_operation_timeout(Duration::from_secs(5));

    let supported = String::from_utf8(client.query_supported().expect("qSupported")).unwrap();
    assert_eq!(supported, "PacketSize=1000;qXfer:features:read+");

    let desc = client
        .read_target_description()
        .expect("qXfer target.xml")
        .expect("advertised target.xml");
    assert_eq!(desc.xml().len(), 9018);
    assert_eq!(desc.xml(), PS2_EE_TARGET_XML);
    assert_eq!(desc.architecture(), Some("mips:5900"));
    assert_eq!(desc.registers().len(), 109);
    assert_eq!(desc.expected_gpacket_bytes(), Some(PS2_EE_GPACKET_BYTES));
    assert_eq!(desc.byte_order(), Some(TargetByteOrder::Little));

    assert_eq!(client.transact(b"?").unwrap(), b"S05");
    assert_eq!(client.transact(b"Hg0").unwrap(), b"OK");
    assert_eq!(client.transact(b"Hc0").unwrap(), b"OK");

    let raw_g = client.read_registers().expect("read 708-byte g packet");
    desc.validate_gpacket(&raw_g).expect("valid 708-byte g");
    let live_regs = ps2_ee_gpacket_to_registers(&raw_g).expect("decode EE regs");
    assert_eq!(u64::from(live_regs.pc), observed_pc);

    let live_insn = client
        .read_memory(u64::from(live_regs.pc), 4)
        .expect("read instruction at PC");
    assert_eq!(
        live_insn.as_slice(),
        &elf_bytes[CODE_FILE_OFFSET + 4..CODE_FILE_OFFSET + 8]
    );

    let live_word = client
        .read_memory(observed_target_va, 4)
        .expect("read data target word");
    assert_eq!(
        u32::from_le_bytes(live_word.try_into().expect("4 bytes")),
        DATA_MARKER_WORD
    );

    // Read-only refusal (`E03`) fails closed.
    assert!(client.write_registers(&raw_g).is_err());
    assert!(
        client
            .write_memory(u64::from(CODE_VA), &[0, 0, 0, 0])
            .is_err()
    );

    assert_eq!(client.transact(b"D").unwrap(), b"OK");
    server
        .join()
        .expect("server thread joined")
        .expect("server exited cleanly");
}

#[test]
fn resymbol_cli_ps2_observe_rejects_moving_alias_and_non_elf() {
    let temp = tempfile::tempdir().expect("create temp dir");
    let bad_path = temp.path().join("not_an_elf.bin");
    let report_path = temp.path().join("should_not_exist.json");
    fs::write(&bad_path, b"not-an-elf-payload").expect("write non-ELF fixture");

    let alias_out = Command::new(cli())
        .arg("--safe-mode")
        .arg("ps2")
        .arg("observe")
        .arg("--profile")
        .arg("latest")
        .arg("--output")
        .arg(&report_path)
        .arg(&bad_path)
        .output()
        .expect("spawn resymbol with moving alias");
    assert!(!alias_out.status.success());
    assert!(!report_path.exists());

    let non_elf_out = Command::new(cli())
        .arg("--safe-mode")
        .arg("ps2")
        .arg("observe")
        .arg("--profile")
        .arg("ps2-ee-r5900-le-core-v1")
        .arg("--output")
        .arg(&report_path)
        .arg(&bad_path)
        .output()
        .expect("spawn resymbol on non-ELF input");
    assert!(!non_elf_out.status.success());
    assert!(!report_path.exists());
}
