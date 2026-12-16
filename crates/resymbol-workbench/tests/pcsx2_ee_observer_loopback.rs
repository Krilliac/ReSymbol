//! End-to-end TCP loopback parity test combining `resymbol-analysis`'s
//! deterministic `ps2_ee_observer` scanner with `resymbol-gdb-remote`'s
//! [`GdbRemoteClient`] over a real loopback socket speaking PCSX2-Omega's
//! exact `OmegaGdbRSP` wire dialect.
//!
//! Every ELF and memory byte is synthetic and redistributable.

use resymbol_analysis::{
    DecoderProfile, Ps2EeObserverLimits, Ps2EeObserverSelection, scan_ps2_ee_observer_sites,
};
use resymbol_gdb_remote::protocol::{encode_packet, hex_encode};
use resymbol_gdb_remote::{
    GdbRemoteClient, PS2_EE_GPACKET_BYTES, PS2_EE_TARGET_XML, Ps2EeCoreRegisters, TargetByteOrder,
    TcpTransport, ps2_ee_gpacket_to_registers,
};
use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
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
const DATA_MARKER_WORD: u32 = 0x1357_2468;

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
    put_u32(&mut bytes, 36, 0x2092_4001); // EE-style e_flags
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
    //   0x00100004: lw  $t1, 0x10($t0)   <-- observer data-access site targeting 0x00200010
    //   0x00100008: jr  $ra
    //   0x0010000c: nop
    let lui_t0 = encode_i_type(0x0f, 0, 8, (DATA_VA >> 16) as u16);
    let lw_t1 = encode_i_type(0x23, 8, 9, DATA_TARGET_OFFSET as u16);
    let jr_ra = encode_special(31, 0, 0, 0, 0x08);
    let nop = 0u32;

    put_u32(&mut bytes, CODE_FILE_OFFSET, lui_t0);
    put_u32(&mut bytes, CODE_FILE_OFFSET + 4, lw_t1);
    put_u32(&mut bytes, CODE_FILE_OFFSET + 8, jr_ra);
    put_u32(&mut bytes, CODE_FILE_OFFSET + 12, nop);

    // Synthetic data word at 0x0020_0010.
    put_u32(
        &mut bytes,
        DATA_FILE_OFFSET + DATA_TARGET_OFFSET as usize,
        DATA_MARKER_WORD,
    );

    bytes
}

fn serve_pcsx2_observer_stub(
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
        } else if matches!(text.as_str(), "c" | "s")
            || text.starts_with('Z')
            || text.starts_with('z')
        {
            (Some(b"E30".to_vec()), false)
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
fn ps2_ee_observer_sites_correlate_with_live_pcsx2_tcp_loopback() {
    // 1. Statically analyze synthetic PS2 EE ELF with ps2_ee_observer.
    let elf_bytes = build_synthetic_ps2_ee_elf();
    let selection =
        Ps2EeObserverSelection::new(DecoderProfile::Ps2EeR5900LeCoreV1).expect("valid EE profile");
    let report = scan_ps2_ee_observer_sites(&elf_bytes, selection, Ps2EeObserverLimits::default())
        .expect("scan synthetic PS2 EE observer sites");

    assert!(
        !report.observer_sites.is_empty(),
        "synthetic routine must yield at least one observer site"
    );
    let site = report
        .observer_sites
        .iter()
        .find(|s| s.instruction_guest_pc == u64::from(CODE_VA + 4))
        .expect("expected observer site at lw $t1, 0x10($t0)");
    let xref = report
        .data_xrefs
        .iter()
        .find(|x| x.instruction_guest_pc == site.instruction_guest_pc)
        .expect("expected resolved data xref for observer site");
    assert_eq!(
        xref.target_guest_va,
        u64::from(DATA_VA + DATA_TARGET_OFFSET)
    );

    // 2. Seed a real TCP loopback mock speaking PCSX2's OmegaGdbRSP dialect with
    //    the ELF's mapped code & data segments and PC halted at the observer site.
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
        pc: u32::try_from(site.instruction_guest_pc).expect("32-bit EE guest PC"),
        epc: CODE_VA,
        ..Ps2EeCoreRegisters::default()
    };
    regs.gpr[8] = u128::from(DATA_VA); // $t0 materialized base

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback listener");
    let addr = listener.local_addr().expect("listener addr");
    let server = thread::spawn(move || {
        let (stream, _) = listener.accept()?;
        serve_pcsx2_observer_stub(stream, regs, memory)
    });

    // 3. Connect ReSymbol's GdbRemoteClient over real loopback TCP and verify
    //    exact target.xml, 708-byte g-packet, PC/instruction/data parity, and
    //    read-only refusals.
    let transport = TcpTransport::connect(addr).expect("connect loopback TCP");
    let mut client = GdbRemoteClient::new(transport).with_operation_timeout(Duration::from_secs(5));

    let supported = String::from_utf8(client.query_supported().expect("qSupported")).unwrap();
    assert_eq!(supported, "PacketSize=1000;qXfer:features:read+");

    let desc = client
        .read_target_description()
        .expect("qXfer target.xml")
        .expect("PCSX2 advertises target.xml");
    assert_eq!(desc.xml().len(), 9018);
    assert_eq!(desc.xml(), PS2_EE_TARGET_XML);
    assert_eq!(desc.architecture(), Some("mips:5900"));
    assert_eq!(desc.registers().len(), 109);
    assert_eq!(desc.expected_gpacket_bytes(), Some(PS2_EE_GPACKET_BYTES));
    assert_eq!(desc.byte_order(), Some(TargetByteOrder::Little));

    assert_eq!(client.transact(b"?").unwrap(), b"S05");
    assert_eq!(client.transact(b"Hg0").unwrap(), b"OK");
    assert_eq!(client.transact(b"Hc0").unwrap(), b"OK");

    let raw_regs = client.read_registers().expect("read g packet");
    desc.validate_gpacket(&raw_regs).expect("valid 708-byte g");
    let live_regs = ps2_ee_gpacket_to_registers(&raw_regs).expect("decode EE regs");
    assert_eq!(u64::from(live_regs.pc), site.instruction_guest_pc);
    assert_eq!(live_regs.gpr[8], u128::from(DATA_VA));

    // Confirm live EE RAM at PC matches the static ELF instruction word.
    let live_insn = client
        .read_memory(u64::from(live_regs.pc), 4)
        .expect("read instruction at PC");
    assert_eq!(
        live_insn.as_slice(),
        &elf_bytes[CODE_FILE_OFFSET + 4..CODE_FILE_OFFSET + 8]
    );

    // Confirm live EE RAM at the observer-resolved data xref matches the static marker.
    let live_data = client
        .read_memory(xref.target_guest_va, 4)
        .expect("read data target");
    assert_eq!(
        u32::from_le_bytes(live_data.try_into().expect("4 bytes")),
        DATA_MARKER_WORD
    );

    // Read-only refusals fail closed.
    assert!(client.write_registers(&raw_regs).is_err());
    assert!(
        client
            .write_memory(u64::from(CODE_VA), &[0, 0, 0, 0])
            .is_err()
    );
    assert!(client.step().is_err());
    assert!(client.cont().is_err());
    assert!(
        client
            .set_breakpoint_with_kind(u64::from(CODE_VA), 4)
            .is_err()
    );

    assert_eq!(client.transact(b"D").unwrap(), b"OK");
    server
        .join()
        .expect("server thread joined")
        .expect("server exited cleanly");
}
