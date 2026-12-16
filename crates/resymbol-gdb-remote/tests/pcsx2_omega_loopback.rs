//! Real TCP loopback integration tests speaking PCSX2-Omega's exact
//! `OmegaGdbRSP` / `OmegaGdbServer` wire dialect against ReSymbol's
//! [`GdbRemoteClient`] + [`TcpTransport`].
//!
//! Every fixture byte below is synthetic and redistributable. No BIOS, disc
//! image, savestate, or external process is used.

use resymbol_gdb_remote::protocol::{encode_packet, hex_encode};
use resymbol_gdb_remote::{
    GdbRemoteClient, PS2_EE_GPACKET_BYTES, PS2_EE_TARGET_XML, Ps2EeCoreRegisters, TargetByteOrder,
    TcpTransport, ps2_ee_gpacket_to_registers,
};
use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::thread;
use std::time::Duration;

const MAX_PACKET_PAYLOAD: usize = 0x1000;
const MAX_MEMORY_READ: u32 = 0x800;

#[derive(Clone, Copy, PartialEq, Eq)]
enum StubPosture {
    /// Matches PCSX2 `OmegaGdbServer.cpp` directly: `G/P/M/X` return `E03`,
    /// `Z0/z0` (4-byte aligned, kind=4) return `OK`, `Z1..` return empty `""`,
    /// malformed `Z0` returns `E01`.
    Pcsx2OmegaStandard,
    /// Strict observer-only posture: refuses writes, stepping, continue, and
    /// breakpoints with `E30` / `E01`.
    StrictReadOnlyObserver,
}

struct MockPcsx2State {
    registers: Ps2EeCoreRegisters,
    memory: BTreeMap<u32, u8>,
    posture: StubPosture,
}

impl MockPcsx2State {
    fn read_byte(&self, addr: u32) -> u8 {
        self.memory.get(&addr).copied().unwrap_or(0)
    }

    fn handle_packet(&self, payload: &str) -> (Option<Vec<u8>>, bool) {
        if payload.is_empty() {
            return (Some(Vec::new()), false);
        }

        if payload == "qSupported" || payload.starts_with("qSupported:") {
            return (
                Some(b"PacketSize=1000;qXfer:features:read+".to_vec()),
                false,
            );
        }

        if let Some(range) = payload.strip_prefix("qXfer:features:read:target.xml:") {
            let reply = handle_target_xml_xfer(range);
            return (Some(reply), false);
        }

        match payload {
            "qC" => return (Some(b"QC1".to_vec()), false),
            "qfThreadInfo" => return (Some(b"m1".to_vec()), false),
            "qsThreadInfo" => return (Some(b"l".to_vec()), false),
            "qAttached" => return (Some(b"1".to_vec()), false),
            "qOffsets" => return (Some(b"Text=0;Data=0;Bss=0".to_vec()), false),
            "Hg0" | "Hg1" | "Hc-1" | "Hc0" | "Hc1" | "T1" => {
                return (Some(b"OK".to_vec()), false);
            }
            "?" => return (Some(b"S05".to_vec()), false),
            "g" => {
                let raw = self.registers.to_gpacket();
                assert_eq!(raw.len(), PS2_EE_GPACKET_BYTES);
                return (Some(hex_encode(&raw)), false);
            }
            "D" => return (Some(b"OK".to_vec()), true),
            "k" => return (None, true),
            _ => {}
        }

        if let Some(rest) = payload.strip_prefix('m') {
            return (Some(self.handle_memory_read(rest)), false);
        }

        if payload.starts_with('Z') || payload.starts_with('z') {
            return (Some(self.handle_breakpoint(payload)), false);
        }

        if payload == "c" || payload == "s" {
            return match self.posture {
                StubPosture::Pcsx2OmegaStandard => (Some(b"S05".to_vec()), false),
                StubPosture::StrictReadOnlyObserver => (Some(b"E30".to_vec()), false),
            };
        }

        if matches!(payload.as_bytes()[0], b'G' | b'P' | b'M' | b'X') {
            return match self.posture {
                StubPosture::Pcsx2OmegaStandard => (Some(b"E03".to_vec()), false),
                StubPosture::StrictReadOnlyObserver => (Some(b"E30".to_vec()), false),
            };
        }

        (Some(Vec::new()), false)
    }

    fn handle_memory_read(&self, rest: &str) -> Vec<u8> {
        let Some((addr_hex, len_hex)) = rest.split_once(',') else {
            return b"E01".to_vec();
        };
        if len_hex.contains(',') {
            return b"E01".to_vec();
        }
        let (Ok(addr), Ok(len)) = (
            u64::from_str_radix(addr_hex, 16),
            u64::from_str_radix(len_hex, 16),
        ) else {
            return b"E01".to_vec();
        };
        if addr > u64::from(u32::MAX)
            || len == 0
            || len > u64::from(MAX_MEMORY_READ)
            || addr + len > u64::from(u32::MAX) + 1
        {
            return b"E01".to_vec();
        }
        let base = addr as u32;
        let count = len as usize;
        let mut bytes = Vec::with_capacity(count);
        for offset in 0..count {
            bytes.push(self.read_byte(base + offset as u32));
        }
        hex_encode(&bytes)
    }

    fn handle_breakpoint(&self, payload: &str) -> Vec<u8> {
        let mut parts = payload[1..].split(',');
        let (Some(ty), Some(addr_hex), Some(kind_hex), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return b"E01".to_vec();
        };
        let (Ok(bp_type), Ok(addr), Ok(kind)) = (
            ty.parse::<u64>(),
            u64::from_str_radix(addr_hex, 16),
            u64::from_str_radix(kind_hex, 16),
        ) else {
            return b"E01".to_vec();
        };
        if bp_type != 0 {
            // PCSX2 answers every unimplemented numeric breakpoint type with
            // an empty packet so the client marks the type unsupported.
            return Vec::new();
        }
        if ty != "0" || addr > u64::from(u32::MAX) || (addr & 3) != 0 || kind != 4 {
            return b"E01".to_vec();
        }
        match self.posture {
            StubPosture::Pcsx2OmegaStandard => b"OK".to_vec(),
            StubPosture::StrictReadOnlyObserver => b"E01".to_vec(),
        }
    }
}

fn handle_target_xml_xfer(range: &str) -> Vec<u8> {
    let Some((off_hex, len_hex)) = range.split_once(',') else {
        return b"E01".to_vec();
    };
    if len_hex.contains(',') {
        return b"E01".to_vec();
    }
    let (Ok(offset), Ok(length)) = (
        u64::from_str_radix(off_hex, 16),
        u64::from_str_radix(len_hex, 16),
    ) else {
        return b"E01".to_vec();
    };
    let xml = PS2_EE_TARGET_XML.as_bytes();
    if offset >= xml.len() as u64 || length == 0 {
        return b"l".to_vec();
    }
    let start = offset as usize;
    let requested = (length as usize).min(MAX_PACKET_PAYLOAD - 1);
    let chunk_len = requested.min(xml.len() - start);
    let prefix = if start + chunk_len < xml.len() {
        b'm'
    } else {
        b'l'
    };
    let mut reply = Vec::with_capacity(1 + chunk_len);
    reply.push(prefix);
    reply.extend_from_slice(&xml[start..start + chunk_len]);
    reply
}

fn serve_one_connection(mut stream: TcpStream, state: MockPcsx2State) -> io::Result<()> {
    stream.set_nodelay(true)?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;

    let mut byte = [0u8; 1];
    loop {
        // Wait for packet start `$` (ignoring client `+` acks).
        loop {
            match stream.read(&mut byte) {
                Ok(0) => return Ok(()),
                Ok(_) => {
                    if byte[0] == b'$' {
                        break;
                    }
                }
                Err(err) => return Err(err),
            }
        }

        // Read payload until `#`, decoding RSP escapes as PCSX2's PacketParser does.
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
        let csum_str = std::str::from_utf8(&csum_hex).unwrap_or("");
        let expected = u8::from_str_radix(csum_str, 16).ok();
        if expected != Some(checksum) {
            stream.write_all(b"-")?;
            stream.flush()?;
            continue;
        }

        stream.write_all(b"+")?;
        let text = String::from_utf8(payload)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
        let (reply, close_after) = state.handle_packet(&text);
        if let Some(reply_payload) = reply {
            let framed = encode_packet(&reply_payload);
            stream.write_all(&framed)?;
        }
        stream.flush()?;
        if close_after {
            return Ok(());
        }
    }
}

fn spawn_mock_pcsx2(state: MockPcsx2State) -> (SocketAddr, thread::JoinHandle<io::Result<()>>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback listener");
    let addr = listener.local_addr().expect("listener local addr");
    let handle = thread::spawn(move || {
        let (stream, _) = listener.accept()?;
        serve_one_connection(stream, state)
    });
    (addr, handle)
}

fn populated_ee_registers() -> Ps2EeCoreRegisters {
    let mut regs = Ps2EeCoreRegisters::default();
    for i in 0..32usize {
        let low = 0x1000_0000_0000_0000u64 + i as u64;
        let high = 0x2000_0000_0000_0000u64 + i as u64;
        regs.gpr[i] = u128::from(low) | (u128::from(high) << 64);
        regs.fpr[i] = 0x3f80_0000u32 + i as u32;
    }
    regs.lo = u128::from(0x5152_5354_5556_5758u64) | (u128::from(0x6162_6364_6566_6768u64) << 64);
    regs.hi = u128::from(0x7172_7374_7576_7778u64) | (u128::from(0x8182_8384_8586_8788u64) << 64);
    regs.status = 0x7003_0c13;
    regs.badvaddr = 0x0010_4000;
    regs.cause = 0x0000_0024;
    regs.pc = 0x0010_0120;
    regs.fcsr = 0x0100_0001;
    regs.fir = 0x0000_2e00;
    regs.epc = 0x0010_011c;
    regs.sa = 0x0000_0008;
    regs.fpu_acc = 0x4049_0fdb;
    regs
}

#[test]
fn pcsx2_omega_dialect_full_loopback_handshake_and_read_only_refusals() {
    let expected_regs = populated_ee_registers();
    let mut memory = BTreeMap::new();
    // Seed a synthetic R5900 code snippet at 0x0010_0120 (`lui $t0, 0x0020; jr $ra; nop`).
    let words: [u32; 3] = [0x3c08_0020, 0x03e0_0008, 0x0000_0000];
    for (idx, word) in words.iter().enumerate() {
        let base = 0x0010_0120u32 + (idx as u32) * 4;
        for (byte_idx, byte) in word.to_le_bytes().into_iter().enumerate() {
            memory.insert(base + byte_idx as u32, byte);
        }
    }

    let (addr, server) = spawn_mock_pcsx2(MockPcsx2State {
        registers: expected_regs,
        memory,
        posture: StubPosture::Pcsx2OmegaStandard,
    });

    let transport = TcpTransport::connect(addr).expect("connect loopback TCP");
    let mut client = GdbRemoteClient::new(transport).with_operation_timeout(Duration::from_secs(5));

    // Exact PCSX2 qSupported response.
    let supported = String::from_utf8(client.query_supported().expect("qSupported")).unwrap();
    assert_eq!(supported, "PacketSize=1000;qXfer:features:read+");

    // Exact multi-chunk qXfer:features:read:target.xml reassembly (9,018 bytes).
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
    assert_eq!(desc.software_breakpoint_kind(), Some(4));

    // PCSX2 thread / session queries.
    assert_eq!(client.transact(b"?").unwrap(), b"S05");
    assert_eq!(client.transact(b"Hg0").unwrap(), b"OK");
    assert_eq!(client.transact(b"Hc0").unwrap(), b"OK");
    assert_eq!(client.transact(b"qC").unwrap(), b"QC1");
    assert_eq!(client.transact(b"qfThreadInfo").unwrap(), b"m1");
    assert_eq!(client.transact(b"qsThreadInfo").unwrap(), b"l");
    assert_eq!(client.transact(b"qAttached").unwrap(), b"1");
    assert_eq!(
        client.transact(b"qOffsets").unwrap(),
        b"Text=0;Data=0;Bss=0"
    );
    assert_eq!(client.transact(b"T1").unwrap(), b"OK");

    // 708-byte little-endian g-packet decode & lossless 128-bit parity.
    let raw_regs = client.read_registers().expect("read 708-byte g packet");
    assert_eq!(raw_regs.len(), PS2_EE_GPACKET_BYTES);
    desc.validate_gpacket(&raw_regs)
        .expect("target description accepts 708-byte g packet");
    let decoded = ps2_ee_gpacket_to_registers(&raw_regs).expect("decode EE registers");
    assert_eq!(decoded, expected_regs);

    // Bounded EE RAM reads (`m`).
    let code = client
        .read_memory(u64::from(decoded.pc), 12)
        .expect("read EE instructions");
    assert_eq!(
        code,
        [
            0x20, 0x00, 0x08, 0x3c, 0x08, 0x00, 0xe0, 0x03, 0x00, 0x00, 0x00, 0x00
        ]
    );
    assert_eq!(client.transact(b"m100120,801").unwrap(), b"E01");
    assert_eq!(client.transact(b"mffffffff,2").unwrap(), b"E01");

    // PCSX2 read-only refusals (`E03` for G/P/M/X).
    assert!(client.write_registers(&raw_regs).is_err());
    assert!(client.write_memory(0x0010_0120, &[0, 0, 0, 0]).is_err());
    assert_eq!(client.transact(b"P25=00001000").unwrap(), b"E03");
    assert_eq!(client.transact(b"X100120,4:abcd").unwrap(), b"E03");

    // Breakpoint wire contract: Z0 kind=4 OK, Z1 empty (unsupported), unaligned Z0 -> E01.
    client
        .set_breakpoint_with_kind(0x0010_0120, 4)
        .expect("aligned Z0 kind=4");
    client
        .remove_breakpoint_with_kind(0x0010_0120, 4)
        .expect("aligned z0 kind=4");
    assert_eq!(client.transact(b"Z1,00100120,4").unwrap(), b"");
    assert_eq!(client.transact(b"Z0,00100122,4").unwrap(), b"E01");

    // Clean detach.
    assert_eq!(client.transact(b"D").unwrap(), b"OK");
    server
        .join()
        .expect("server thread joined")
        .expect("server exited cleanly");
}

#[test]
fn pcsx2_observer_mode_refuses_mutations_execution_and_breakpoints() {
    let regs = populated_ee_registers();
    let (addr, server) = spawn_mock_pcsx2(MockPcsx2State {
        registers: regs,
        memory: BTreeMap::new(),
        posture: StubPosture::StrictReadOnlyObserver,
    });

    let transport = TcpTransport::connect(addr).expect("connect loopback TCP");
    let mut client = GdbRemoteClient::new(transport).with_operation_timeout(Duration::from_secs(5));

    // Read-only handshake, registers, and memory still succeed.
    let desc = client
        .read_target_description()
        .expect("target description")
        .expect("advertised");
    assert_eq!(desc.architecture(), Some("mips:5900"));
    assert_eq!(client.transact(b"?").unwrap(), b"S05");
    let raw = client.read_registers().expect("read registers");
    assert_eq!(raw.len(), PS2_EE_GPACKET_BYTES);
    let _ = client.read_memory(0x0010_0120, 4).expect("read memory");

    // Write, continue, step, and breakpoint packets all fail closed on E30/E01.
    assert!(client.write_registers(&raw).is_err());
    assert!(client.write_memory(0x0010_0120, &[1, 2, 3, 4]).is_err());
    assert!(client.cont().is_err());
    assert!(client.step().is_err());
    assert!(client.set_breakpoint_with_kind(0x0010_0120, 4).is_err());
    assert!(client.remove_breakpoint_with_kind(0x0010_0120, 4).is_err());

    assert_eq!(client.transact(b"D").unwrap(), b"OK");
    server
        .join()
        .expect("server thread joined")
        .expect("server exited cleanly");
}
