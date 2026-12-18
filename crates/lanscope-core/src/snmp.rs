//! SNMP client: v1, v2c and v3 (USM authentication and privacy), GET and table walks.
//!
//! Used to read the standard `system` group (sysDescr, sysUpTime, sysContact, sysName,
//! sysLocation) of printers, switches, routers, NAS boxes and UPS cards, and to read a
//! router's ARP table so devices on *other* subnets get MAC addresses too.
//!
//! SNMPv3 follows RFC 3414 (USM, HMAC-MD5/SHA-1, DES), RFC 3826 (AES-128) and RFC 7860
//! (HMAC-SHA-2).

use crate::mac::Mac;
use anyhow::{anyhow, bail, Result};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;

// ═══ Public data types ═══════════════════════════════════════════════════════

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct SnmpInfo {
    pub name: Option<String>,
    pub description: Option<String>,
    pub location: Option<String>,
    pub contact: Option<String>,
    pub uptime_secs: Option<u64>,
}

impl SnmpInfo {
    fn is_empty(&self) -> bool {
        self.name.is_none() && self.description.is_none() && self.uptime_secs.is_none()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AuthProtocol {
    /// noAuthNoPriv
    None,
    Md5,
    #[default]
    Sha1,
    Sha224,
    Sha256,
    Sha384,
    Sha512,
}

impl AuthProtocol {
    pub const ALL: [AuthProtocol; 7] = [
        AuthProtocol::None,
        AuthProtocol::Md5,
        AuthProtocol::Sha1,
        AuthProtocol::Sha224,
        AuthProtocol::Sha256,
        AuthProtocol::Sha384,
        AuthProtocol::Sha512,
    ];

    pub fn label(self) -> &'static str {
        match self {
            AuthProtocol::None => "none",
            AuthProtocol::Md5 => "MD5",
            AuthProtocol::Sha1 => "SHA-1",
            AuthProtocol::Sha224 => "SHA-224",
            AuthProtocol::Sha256 => "SHA-256",
            AuthProtocol::Sha384 => "SHA-384",
            AuthProtocol::Sha512 => "SHA-512",
        }
    }

    /// Length of the truncated HMAC carried in messages.
    fn mac_len(self) -> usize {
        match self {
            AuthProtocol::None => 0,
            AuthProtocol::Md5 | AuthProtocol::Sha1 => 12,
            AuthProtocol::Sha224 => 16,
            AuthProtocol::Sha256 => 24,
            AuthProtocol::Sha384 => 32,
            AuthProtocol::Sha512 => 48,
        }
    }
}

impl std::str::FromStr for AuthProtocol {
    type Err = anyhow::Error;
    fn from_str(s: &str) -> Result<Self> {
        let t = s.to_ascii_lowercase().replace(['-', '_'], "");
        Ok(match t.as_str() {
            "none" | "" => AuthProtocol::None,
            "md5" => AuthProtocol::Md5,
            "sha" | "sha1" => AuthProtocol::Sha1,
            "sha224" => AuthProtocol::Sha224,
            "sha256" => AuthProtocol::Sha256,
            "sha384" => AuthProtocol::Sha384,
            "sha512" => AuthProtocol::Sha512,
            _ => bail!(
                "unknown SNMPv3 auth protocol '{s}' (md5, sha, sha224, sha256, sha384, sha512)"
            ),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PrivProtocol {
    /// authNoPriv
    None,
    Des,
    #[default]
    Aes128,
}

impl PrivProtocol {
    pub const ALL: [PrivProtocol; 3] =
        [PrivProtocol::None, PrivProtocol::Des, PrivProtocol::Aes128];

    pub fn label(self) -> &'static str {
        match self {
            PrivProtocol::None => "none",
            PrivProtocol::Des => "DES",
            PrivProtocol::Aes128 => "AES-128",
        }
    }
}

impl std::str::FromStr for PrivProtocol {
    type Err = anyhow::Error;
    fn from_str(s: &str) -> Result<Self> {
        let t = s.to_ascii_lowercase().replace(['-', '_'], "");
        Ok(match t.as_str() {
            "none" | "" => PrivProtocol::None,
            "des" => PrivProtocol::Des,
            "aes" | "aes128" => PrivProtocol::Aes128,
            _ => bail!("unknown SNMPv3 privacy protocol '{s}' (des, aes)"),
        })
    }
}

/// SNMPv3 user-based security settings.
#[derive(Clone, PartialEq, Eq)]
pub struct V3 {
    pub user: String,
    pub auth: AuthProtocol,
    pub auth_pass: String,
    pub privacy: PrivProtocol,
    pub priv_pass: String,
}

impl std::fmt::Debug for V3 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never print passphrases.
        f.debug_struct("V3")
            .field("user", &self.user)
            .field("auth", &self.auth)
            .field("privacy", &self.privacy)
            .finish_non_exhaustive()
    }
}

/// How to talk to an agent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Security {
    V1(String),
    V2c(String),
    V3(V3),
}

#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Int(i64),
    Bytes(Vec<u8>),
    Null,
    Oid(Vec<u32>),
    Ip(Ipv4Addr),
    Counter(u64),
    Ticks(u64),
    NoSuchObject,
    NoSuchInstance,
    EndOfMib,
    Other(u8, Vec<u8>),
}

impl Value {
    pub fn text(&self) -> Option<String> {
        match self {
            Value::Bytes(b) => clean_text(b),
            Value::Int(i) => Some(i.to_string()),
            Value::Counter(c) | Value::Ticks(c) => Some(c.to_string()),
            Value::Ip(ip) => Some(ip.to_string()),
            Value::Oid(o) => Some(oid_string(o)),
            _ => None,
        }
    }

    fn is_exception(&self) -> bool {
        matches!(
            self,
            Value::NoSuchObject | Value::NoSuchInstance | Value::EndOfMib
        )
    }
}

pub type VarBind = (Vec<u32>, Value);

pub fn oid_string(o: &[u32]) -> String {
    o.iter().map(u32::to_string).collect::<Vec<_>>().join(".")
}

pub fn parse_oid(s: &str) -> Result<Vec<u32>> {
    s.trim_start_matches('.')
        .split('.')
        .map(|p| p.parse::<u32>().map_err(|_| anyhow!("invalid OID '{s}'")))
        .collect()
}

const SYS_DESCR: &[u32] = &[1, 3, 6, 1, 2, 1, 1, 1, 0];
const SYS_UPTIME: &[u32] = &[1, 3, 6, 1, 2, 1, 1, 3, 0];
const SYS_CONTACT: &[u32] = &[1, 3, 6, 1, 2, 1, 1, 4, 0];
const SYS_NAME: &[u32] = &[1, 3, 6, 1, 2, 1, 1, 5, 0];
const SYS_LOCATION: &[u32] = &[1, 3, 6, 1, 2, 1, 1, 6, 0];
const OIDS: [&[u32]; 5] = [SYS_DESCR, SYS_UPTIME, SYS_CONTACT, SYS_NAME, SYS_LOCATION];

/// ipNetToMediaPhysAddress (RFC 1213) and ipNetToPhysicalPhysAddress (RFC 4293).
const ARP_OLD: &[u32] = &[1, 3, 6, 1, 2, 1, 4, 22, 1, 2];
const ARP_NEW: &[u32] = &[1, 3, 6, 1, 2, 1, 4, 35, 1, 4];

const PDU_GET: u8 = 0xA0;
const PDU_GETNEXT: u8 = 0xA1;
const PDU_RESPONSE: u8 = 0xA2;
const PDU_GETBULK: u8 = 0xA5;
const PDU_REPORT: u8 = 0xA8;

// ═══ BER encoding ════════════════════════════════════════════════════════════

fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = body.len();
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes: Vec<u8> = len
            .to_be_bytes()
            .iter()
            .copied()
            .skip_while(|b| *b == 0)
            .collect();
        out.push(0x80 | bytes.len() as u8);
        out.extend(bytes);
    }
    out.extend_from_slice(body);
    out
}

fn int(v: i64) -> Vec<u8> {
    let bytes = v.to_be_bytes();
    let mut start = 0;
    while start < 7
        && ((bytes[start] == 0x00 && bytes[start + 1] & 0x80 == 0)
            || (bytes[start] == 0xFF && bytes[start + 1] & 0x80 != 0))
    {
        start += 1;
    }
    tlv(0x02, &bytes[start..])
}

fn oid(parts: &[u32]) -> Vec<u8> {
    let mut body = vec![(parts[0] * 40 + parts.get(1).copied().unwrap_or(0)) as u8];
    for &p in parts.iter().skip(2) {
        let mut stack = vec![(p & 0x7F) as u8];
        let mut v = p >> 7;
        while v > 0 {
            stack.push(0x80 | (v & 0x7F) as u8);
            v >>= 7;
        }
        body.extend(stack.iter().rev());
    }
    tlv(0x06, &body)
}

fn pdu(tag: u8, request_id: i32, oids: &[Vec<u32>], bulk: Option<i64>) -> Vec<u8> {
    let varbinds: Vec<u8> = oids
        .iter()
        .flat_map(|o| tlv(0x30, &[oid(o), vec![0x05, 0x00]].concat()))
        .collect();
    // For GetBulk the two error fields carry non-repeaters and max-repetitions.
    let (a, b) = match bulk {
        Some(max) => (0, max),
        None => (0, 0),
    };
    tlv(
        tag,
        &[int(request_id as i64), int(a), int(b), tlv(0x30, &varbinds)].concat(),
    )
}

fn community_message(version: i64, community: &str, pdu: &[u8]) -> Vec<u8> {
    tlv(
        0x30,
        &[int(version), tlv(0x04, community.as_bytes()), pdu.to_vec()].concat(),
    )
}

/// v1/v2c GetRequest for the system group (kept for tests and compatibility).
pub fn build_get(version: i64, community: &str, request_id: i32) -> Vec<u8> {
    let oids: Vec<Vec<u32>> = OIDS.iter().map(|o| o.to_vec()).collect();
    community_message(version, community, &pdu(PDU_GET, request_id, &oids, None))
}

// ═══ BER decoding ════════════════════════════════════════════════════════════

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Reader { buf, pos: 0 }
    }

    fn done(&self) -> bool {
        self.pos >= self.buf.len()
    }

    fn next(&mut self) -> Option<(u8, &'a [u8])> {
        let tag = *self.buf.get(self.pos)?;
        let first = *self.buf.get(self.pos + 1)? as usize;
        let mut p = self.pos + 2;
        let len = if first & 0x80 == 0 {
            first
        } else {
            let n = first & 0x7F;
            if n == 0 || n > 4 {
                return None;
            }
            let mut l = 0usize;
            for _ in 0..n {
                l = (l << 8) | *self.buf.get(p)? as usize;
                p += 1;
            }
            l
        };
        let value = self.buf.get(p..p + len)?;
        self.pos = p + len;
        Some((tag, value))
    }
}

fn decode_oid(b: &[u8]) -> Vec<u32> {
    let Some(&first) = b.first() else {
        return vec![];
    };
    let mut out = vec![(first / 40) as u32, (first % 40) as u32];
    let mut v = 0u32;
    for &byte in &b[1..] {
        v = (v << 7) | (byte & 0x7F) as u32;
        if byte & 0x80 == 0 {
            out.push(v);
            v = 0;
        }
    }
    out
}

fn decode_uint(b: &[u8]) -> u64 {
    b.iter().fold(0u64, |acc, x| (acc << 8) | *x as u64)
}

fn decode_int(b: &[u8]) -> i64 {
    if b.is_empty() {
        return 0;
    }
    let mut v: i64 = if b[0] & 0x80 != 0 { -1 } else { 0 };
    for &x in b {
        v = (v << 8) | x as i64;
    }
    v
}

fn clean_text(b: &[u8]) -> Option<String> {
    let s: String = String::from_utf8_lossy(b)
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let s = s.split_whitespace().collect::<Vec<_>>().join(" ");
    (!s.is_empty()).then(|| s.chars().take(200).collect())
}

fn decode_value(tag: u8, v: &[u8]) -> Value {
    match tag {
        0x02 => Value::Int(decode_int(v)),
        0x04 => Value::Bytes(v.to_vec()),
        0x05 => Value::Null,
        0x06 => Value::Oid(decode_oid(v)),
        0x40 if v.len() == 4 => Value::Ip(Ipv4Addr::new(v[0], v[1], v[2], v[3])),
        0x41 | 0x42 | 0x46 => Value::Counter(decode_uint(v)),
        0x43 => Value::Ticks(decode_uint(v)),
        0x80 => Value::NoSuchObject,
        0x81 => Value::NoSuchInstance,
        0x82 => Value::EndOfMib,
        t => Value::Other(t, v.to_vec()),
    }
}

#[derive(Debug)]
struct Pdu {
    tag: u8,
    request_id: i64,
    error_status: u64,
    error_index: u64,
    varbinds: Vec<VarBind>,
}

fn parse_pdu(tag: u8, body: &[u8]) -> Option<Pdu> {
    let mut p = Reader::new(body);
    let (_, rid) = p.next()?;
    let (_, err) = p.next()?;
    let (_, idx) = p.next()?;
    let (_, vbs) = p.next()?;
    let mut varbinds = Vec::new();
    let mut r = Reader::new(vbs);
    while !r.done() {
        let (_, pair) = r.next()?;
        let mut pr = Reader::new(pair);
        let (_, o) = pr.next()?;
        let (vt, v) = pr.next()?;
        varbinds.push((decode_oid(o), decode_value(vt, v)));
    }
    Some(Pdu {
        tag,
        request_id: decode_int(rid),
        error_status: decode_uint(err),
        error_index: decode_uint(idx),
        varbinds,
    })
}

fn info_from(varbinds: &[VarBind]) -> Option<SnmpInfo> {
    let mut info = SnmpInfo::default();
    for (o, v) in varbinds {
        match (o.as_slice(), v) {
            (SYS_DESCR, Value::Bytes(b)) => info.description = clean_text(b),
            (SYS_NAME, Value::Bytes(b)) => info.name = clean_text(b),
            (SYS_LOCATION, Value::Bytes(b)) => info.location = clean_text(b),
            (SYS_CONTACT, Value::Bytes(b)) => info.contact = clean_text(b),
            (SYS_UPTIME, Value::Ticks(t)) => info.uptime_secs = Some(t / 100),
            _ => {}
        }
    }
    (!info.is_empty()).then_some(info)
}

/// Parse a v1/v2c GetResponse to the system-group request `request_id`.
pub fn parse_response(buf: &[u8], request_id: i32) -> Option<SnmpInfo> {
    let (tag, msg) = Reader::new(buf).next()?;
    if tag != 0x30 {
        return None;
    }
    let mut r = Reader::new(msg);
    let _version = r.next()?;
    let _community = r.next()?;
    let (pdu_tag, body) = r.next()?;
    if pdu_tag != PDU_RESPONSE {
        return None;
    }
    let p = parse_pdu(pdu_tag, body)?;
    if p.request_id != request_id as i64 || p.error_status != 0 {
        return None;
    }
    info_from(&p.varbinds)
}

// ═══ SNMPv3 USM cryptography ═════════════════════════════════════════════════

mod usm {
    use super::{AuthProtocol, PrivProtocol};
    use anyhow::{anyhow, Result};
    use hmac::{Hmac, Mac};
    use sha2::Digest;

    fn key_gen<D: Digest>(password: &[u8], engine_id: &[u8]) -> Vec<u8> {
        // RFC 3414 A.2: hash 1 MiB of the repeated password, then localize.
        let mut d = D::new();
        let mut buf = [0u8; 64];
        let mut idx = 0usize;
        for _ in 0..(1_048_576 / 64) {
            for b in buf.iter_mut() {
                *b = password[idx % password.len()];
                idx += 1;
            }
            d.update(buf);
        }
        let ku = d.finalize();
        let mut d = D::new();
        d.update(&ku);
        d.update(engine_id);
        d.update(&ku);
        d.finalize().to_vec()
    }

    /// Localized key for `auth`'s hash.
    pub fn localized_key(auth: AuthProtocol, password: &str, engine_id: &[u8]) -> Result<Vec<u8>> {
        if auth == AuthProtocol::None {
            return Ok(Vec::new());
        }
        let p = password.as_bytes();
        if p.len() < 8 {
            return Err(anyhow!("SNMPv3 passphrases must be at least 8 characters"));
        }
        Ok(match auth {
            AuthProtocol::None => Vec::new(),
            AuthProtocol::Md5 => key_gen::<md5::Md5>(p, engine_id),
            AuthProtocol::Sha1 => key_gen::<sha1::Sha1>(p, engine_id),
            AuthProtocol::Sha224 => key_gen::<sha2::Sha224>(p, engine_id),
            AuthProtocol::Sha256 => key_gen::<sha2::Sha256>(p, engine_id),
            AuthProtocol::Sha384 => key_gen::<sha2::Sha384>(p, engine_id),
            AuthProtocol::Sha512 => key_gen::<sha2::Sha512>(p, engine_id),
        })
    }

    fn hmac_with<M: Mac + hmac::digest::KeyInit>(key: &[u8], data: &[u8]) -> Vec<u8> {
        let mut m =
            <M as hmac::digest::KeyInit>::new_from_slice(key).expect("HMAC takes any key length");
        m.update(data);
        m.finalize().into_bytes().to_vec()
    }

    /// Truncated HMAC over a whole message.
    pub fn sign(auth: AuthProtocol, key: &[u8], msg: &[u8]) -> Vec<u8> {
        let full = match auth {
            AuthProtocol::None => return Vec::new(),
            AuthProtocol::Md5 => hmac_with::<Hmac<md5::Md5>>(key, msg),
            AuthProtocol::Sha1 => hmac_with::<Hmac<sha1::Sha1>>(key, msg),
            AuthProtocol::Sha224 => hmac_with::<Hmac<sha2::Sha224>>(key, msg),
            AuthProtocol::Sha256 => hmac_with::<Hmac<sha2::Sha256>>(key, msg),
            AuthProtocol::Sha384 => hmac_with::<Hmac<sha2::Sha384>>(key, msg),
            AuthProtocol::Sha512 => hmac_with::<Hmac<sha2::Sha512>>(key, msg),
        };
        full[..auth.mac_len()].to_vec()
    }

    /// Encrypt a scoped PDU. Returns (ciphertext, msgPrivacyParameters).
    pub fn encrypt(
        privacy: PrivProtocol,
        key: &[u8],
        boots: i64,
        time: i64,
        salt: u64,
        plain: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>)> {
        match privacy {
            PrivProtocol::None => Ok((plain.to_vec(), Vec::new())),
            PrivProtocol::Des => {
                use cbc::cipher::{block_padding::NoPadding, BlockEncryptMut, KeyIvInit};
                let salt_bytes =
                    [(boots as u32).to_be_bytes(), (salt as u32).to_be_bytes()].concat();
                let iv: Vec<u8> = key[8..16]
                    .iter()
                    .zip(&salt_bytes)
                    .map(|(a, b)| a ^ b)
                    .collect();
                let mut buf = plain.to_vec();
                buf.resize(plain.len().div_ceil(8) * 8, 0);
                let len = buf.len();
                cbc::Encryptor::<des::Des>::new_from_slices(&key[..8], &iv)
                    .map_err(|e| anyhow!("DES key: {e}"))?
                    .encrypt_padded_mut::<NoPadding>(&mut buf, len)
                    .map_err(|e| anyhow!("DES: {e}"))?;
                Ok((buf, salt_bytes))
            }
            PrivProtocol::Aes128 => {
                use cfb_mode::cipher::{AsyncStreamCipher, KeyIvInit};
                let salt_bytes = salt.to_be_bytes().to_vec();
                let iv = [
                    (boots as u32).to_be_bytes().as_slice(),
                    (time as u32).to_be_bytes().as_slice(),
                    &salt_bytes,
                ]
                .concat();
                let mut buf = plain.to_vec();
                cfb_mode::Encryptor::<aes::Aes128>::new_from_slices(&key[..16], &iv)
                    .map_err(|e| anyhow!("AES key: {e}"))?
                    .encrypt(&mut buf);
                Ok((buf, salt_bytes))
            }
        }
    }

    pub fn decrypt(
        privacy: PrivProtocol,
        key: &[u8],
        boots: i64,
        time: i64,
        params: &[u8],
        cipher: &[u8],
    ) -> Result<Vec<u8>> {
        match privacy {
            PrivProtocol::None => Ok(cipher.to_vec()),
            PrivProtocol::Des => {
                use cbc::cipher::{block_padding::NoPadding, BlockDecryptMut, KeyIvInit};
                if params.len() != 8 || !cipher.len().is_multiple_of(8) {
                    return Err(anyhow!("malformed DES-encrypted message"));
                }
                let iv: Vec<u8> = key[8..16].iter().zip(params).map(|(a, b)| a ^ b).collect();
                let mut buf = cipher.to_vec();
                cbc::Decryptor::<des::Des>::new_from_slices(&key[..8], &iv)
                    .map_err(|e| anyhow!("DES key: {e}"))?
                    .decrypt_padded_mut::<NoPadding>(&mut buf)
                    .map_err(|e| anyhow!("DES: {e}"))?;
                Ok(buf)
            }
            PrivProtocol::Aes128 => {
                use cfb_mode::cipher::{AsyncStreamCipher, KeyIvInit};
                if params.len() != 8 {
                    return Err(anyhow!("malformed AES-encrypted message"));
                }
                let iv = [
                    (boots as u32).to_be_bytes().as_slice(),
                    (time as u32).to_be_bytes().as_slice(),
                    params,
                ]
                .concat();
                let mut buf = cipher.to_vec();
                cfb_mode::Decryptor::<aes::Aes128>::new_from_slices(&key[..16], &iv)
                    .map_err(|e| anyhow!("AES key: {e}"))?
                    .decrypt(&mut buf);
                Ok(buf)
            }
        }
    }
}

// ═══ Session ═════════════════════════════════════════════════════════════════

struct Engine {
    id: Vec<u8>,
    boots: i64,
    time: i64,
    at: Instant,
    auth_key: Vec<u8>,
    priv_key: Vec<u8>,
}

impl Engine {
    fn now(&self) -> i64 {
        self.time + self.at.elapsed().as_secs() as i64
    }
}

struct V3Reply {
    boots: i64,
    time: i64,
    pdu: Pdu,
}

/// A conversation with one agent.
pub struct Session {
    sock: UdpSocket,
    peer: SocketAddr,
    sec: Security,
    timeout: Duration,
    retries: u32,
    next_id: i32,
    salt: u64,
    engine: Option<Engine>,
}

const USM_STATS: &[u32] = &[1, 3, 6, 1, 6, 3, 15, 1, 1];

impl Session {
    pub async fn new(ip: IpAddr, sec: Security, timeout: Duration) -> Result<Self> {
        let bind = if ip.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
        let sock = UdpSocket::bind(bind).await?;
        let seed = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos() as u64
            ^ ((std::process::id() as u64) << 32);
        Ok(Session {
            sock,
            peer: SocketAddr::new(ip, 161),
            sec,
            timeout,
            retries: 1,
            next_id: (seed as i32 & 0x3FFF_FFFF) | 1,
            salt: seed,
            engine: None,
        })
    }

    pub fn with_retries(mut self, retries: u32) -> Self {
        self.retries = retries;
        self
    }

    fn id(&mut self) -> i32 {
        self.next_id = self.next_id.wrapping_add(1) & 0x3FFF_FFFF;
        self.next_id
    }

    pub async fn get(&mut self, oids: &[Vec<u32>]) -> Result<Vec<VarBind>> {
        self.request(PDU_GET, oids, None).await
    }

    pub async fn get_next(&mut self, oids: &[Vec<u32>]) -> Result<Vec<VarBind>> {
        self.request(PDU_GETNEXT, oids, None).await
    }

    /// Walk a subtree with GetBulk (v2c/v3) or GetNext (v1), up to `limit` entries.
    pub async fn walk(&mut self, root: &[u32], limit: usize) -> Result<Vec<VarBind>> {
        let mut out = Vec::new();
        let mut cursor = root.to_vec();
        let bulk = !matches!(self.sec, Security::V1(_));
        'outer: while out.len() < limit {
            let batch = if bulk {
                self.request(PDU_GETBULK, std::slice::from_ref(&cursor), Some(25))
                    .await?
            } else {
                self.request(PDU_GETNEXT, std::slice::from_ref(&cursor), None)
                    .await?
            };
            if batch.is_empty() {
                break;
            }
            for (o, v) in batch {
                if !o.starts_with(root) || v.is_exception() || o <= cursor {
                    break 'outer;
                }
                cursor = o.clone();
                out.push((o, v));
                if out.len() >= limit {
                    break 'outer;
                }
            }
        }
        Ok(out)
    }

    async fn request(
        &mut self,
        tag: u8,
        oids: &[Vec<u32>],
        bulk: Option<i64>,
    ) -> Result<Vec<VarBind>> {
        let p = match self.sec.clone() {
            Security::V1(c) => self.community_request(0, &c, tag, oids, bulk).await?,
            Security::V2c(c) => self.community_request(1, &c, tag, oids, bulk).await?,
            Security::V3(v3) => self.v3_request(&v3, tag, oids, bulk).await?,
        };
        if p.error_status != 0 {
            // noSuchName (2) from v1 agents at the end of a walk is not an error.
            if p.error_status == 2 && tag == PDU_GETNEXT {
                return Ok(Vec::new());
            }
            bail!(
                "agent returned error {} at index {}",
                p.error_status,
                p.error_index
            );
        }
        Ok(p.varbinds)
    }

    async fn exchange<F>(&mut self, packet: &[u8], mut accept: F) -> Result<Vec<u8>>
    where
        F: FnMut(&[u8]) -> bool,
    {
        let mut buf = vec![0u8; 65535];
        for _ in 0..=self.retries {
            self.sock.send_to(packet, self.peer).await?;
            let deadline = tokio::time::Instant::now() + self.timeout;
            while let Ok(Ok((n, from))) =
                tokio::time::timeout_at(deadline, self.sock.recv_from(&mut buf)).await
            {
                if from.ip() == self.peer.ip() && accept(&buf[..n]) {
                    return Ok(buf[..n].to_vec());
                }
            }
        }
        bail!("no answer from {} (SNMP timeout)", self.peer.ip())
    }

    async fn community_request(
        &mut self,
        version: i64,
        community: &str,
        tag: u8,
        oids: &[Vec<u32>],
        bulk: Option<i64>,
    ) -> Result<Pdu> {
        let rid = self.id();
        let msg = community_message(version, community, &pdu(tag, rid, oids, bulk));
        let reply = self
            .exchange(&msg, |b| {
                parse_community(b).is_some_and(|p| p.request_id == rid as i64)
            })
            .await?;
        parse_community(&reply).ok_or_else(|| anyhow!("malformed SNMP response"))
    }

    // ── v3 ──────────────────────────────────────────────────────────────────

    async fn discover(&mut self, v3: &V3) -> Result<()> {
        let msg_id = self.id();
        let scoped = tlv(
            0x30,
            &[
                tlv(0x04, b""),
                tlv(0x04, b""),
                pdu(PDU_GET, self.id(), &[], None),
            ]
            .concat(),
        );
        let usm = tlv(
            0x04,
            &tlv(
                0x30,
                &[
                    tlv(0x04, b""),
                    int(0),
                    int(0),
                    tlv(0x04, b""),
                    tlv(0x04, b""),
                    tlv(0x04, b""),
                ]
                .concat(),
            ),
        );
        let msg = v3_envelope(msg_id, 0x04, &usm, &scoped);
        let reply = self
            .exchange(&msg, |b| v3_msg_id(b) == Some(msg_id as i64))
            .await?;
        let (engine_id, boots, time) =
            v3_engine(&reply).ok_or_else(|| anyhow!("malformed SNMPv3 discovery reply"))?;
        if engine_id.is_empty() {
            bail!("agent did not report an SNMPv3 engine ID");
        }
        let auth_key = usm::localized_key(v3.auth, &v3.auth_pass, &engine_id)?;
        let priv_key = if v3.privacy != PrivProtocol::None {
            usm::localized_key(v3.auth, &v3.priv_pass, &engine_id)?
        } else {
            Vec::new()
        };
        self.engine = Some(Engine {
            id: engine_id,
            boots,
            time,
            at: Instant::now(),
            auth_key,
            priv_key,
        });
        Ok(())
    }

    async fn v3_request(
        &mut self,
        v3: &V3,
        tag: u8,
        oids: &[Vec<u32>],
        bulk: Option<i64>,
    ) -> Result<Pdu> {
        if v3.privacy != PrivProtocol::None && v3.auth == AuthProtocol::None {
            bail!("SNMPv3 privacy needs an authentication protocol too");
        }
        if self.engine.is_none() {
            self.discover(v3).await?;
        }
        for attempt in 0..2 {
            let rid = self.id();
            let msg_id = self.id();
            let msg = self.v3_message(v3, msg_id, &pdu(tag, rid, oids, bulk))?;
            let raw = match self
                .exchange(&msg, |b| v3_msg_id(b) == Some(msg_id as i64))
                .await
            {
                Ok(r) => r,
                // Agents drop messages they can't decrypt without saying so.
                Err(e) if v3.privacy != PrivProtocol::None => {
                    bail!("{e}; the agent answered discovery, so the privacy passphrase or protocol is probably wrong")
                }
                Err(e) => return Err(e),
            };
            let reply = self.v3_decode(v3, &raw)?;
            if reply.pdu.tag == PDU_REPORT {
                let stat = reply
                    .pdu
                    .varbinds
                    .first()
                    .and_then(|(o, _)| o.strip_prefix(USM_STATS))
                    .and_then(|rest| rest.first().copied());
                match stat {
                    // notInTimeWindows: resynchronise the clock and retry once.
                    Some(2) if attempt == 0 => {
                        if let Some(e) = self.engine.as_mut() {
                            e.boots = reply.boots;
                            e.time = reply.time;
                            e.at = Instant::now();
                        }
                        continue;
                    }
                    // unknownEngineIDs: rediscover and retry once.
                    Some(4) if attempt == 0 => {
                        self.engine = None;
                        self.discover(v3).await?;
                        continue;
                    }
                    Some(1) => bail!("SNMPv3: security level not supported for this user"),
                    Some(3) => bail!("SNMPv3: unknown user name '{}'", v3.user),
                    Some(5) => {
                        bail!("SNMPv3: authentication failed (wrong passphrase or protocol)")
                    }
                    Some(6) => {
                        bail!("SNMPv3: decryption failed (wrong privacy passphrase or protocol)")
                    }
                    _ => bail!("SNMPv3: agent sent a report instead of an answer"),
                }
            }
            if reply.pdu.request_id != rid as i64 {
                bail!("SNMPv3: mismatched response");
            }
            return Ok(reply.pdu);
        }
        bail!("SNMPv3: could not synchronise with the agent")
    }

    fn v3_message(&mut self, v3: &V3, msg_id: i32, pdu: &[u8]) -> Result<Vec<u8>> {
        let e = self.engine.as_ref().expect("discovered");
        let (boots, time) = (e.boots, e.now());
        let scoped = tlv(
            0x30,
            &[tlv(0x04, &e.id), tlv(0x04, b""), pdu.to_vec()].concat(),
        );
        let authed = v3.auth != AuthProtocol::None;
        let private = v3.privacy != PrivProtocol::None;
        let (data, priv_params) = if private {
            self.salt = self.salt.wrapping_add(1);
            let (c, p) = usm::encrypt(v3.privacy, &e.priv_key, boots, time, self.salt, &scoped)?;
            (tlv(0x04, &c), p)
        } else {
            (scoped, Vec::new())
        };
        let prefix = [
            tlv(0x04, &e.id),
            int(boots),
            int(time),
            tlv(0x04, v3.user.as_bytes()),
        ]
        .concat();
        let mac_len = v3.auth.mac_len();
        let usm_content = [
            prefix.clone(),
            tlv(0x04, &vec![0u8; mac_len]),
            tlv(0x04, &priv_params),
        ]
        .concat();
        let usm_seq = tlv(0x30, &usm_content);
        let usm_oct = tlv(0x04, &usm_seq);
        let flags = (authed as u8) | ((private as u8) << 1) | 0x04;
        let mut msg = v3_envelope(msg_id, flags, &usm_oct, &data);
        if authed {
            let start = find(&msg, &usm_oct).ok_or_else(|| anyhow!("internal: USM not found"))?;
            let hdr = |whole: &[u8], content: &[u8]| whole.len() - content.len();
            let at =
                start + hdr(&usm_oct, &usm_seq) + hdr(&usm_seq, &usm_content) + prefix.len() + 2;
            let mac = usm::sign(v3.auth, &e.auth_key, &msg);
            msg[at..at + mac_len].copy_from_slice(&mac);
        }
        Ok(msg)
    }

    fn v3_decode(&self, v3: &V3, raw: &[u8]) -> Result<V3Reply> {
        let bad = || anyhow!("malformed SNMPv3 response");
        let (_, outer) = Reader::new(raw).next().ok_or_else(bad)?;
        let mut r = Reader::new(outer);
        let _version = r.next().ok_or_else(bad)?;
        let (_, global) = r.next().ok_or_else(bad)?;
        let mut g = Reader::new(global);
        let _id = g.next().ok_or_else(bad)?;
        let _max = g.next().ok_or_else(bad)?;
        let (_, flags) = g.next().ok_or_else(bad)?;
        let flags = *flags.first().unwrap_or(&0);
        let (_, usm_bytes) = r.next().ok_or_else(bad)?;
        let (_, usm_seq) = Reader::new(usm_bytes).next().ok_or_else(bad)?;
        let mut u = Reader::new(usm_seq);
        let (_, engine_id) = u.next().ok_or_else(bad)?;
        let (_, boots) = u.next().ok_or_else(bad)?;
        let (_, time) = u.next().ok_or_else(bad)?;
        let _user = u.next().ok_or_else(bad)?;
        let (_, auth_params) = u.next().ok_or_else(bad)?;
        let (_, priv_params) = u.next().ok_or_else(bad)?;
        let (boots, time) = (decode_int(boots), decode_int(time));
        let (data_tag, data) = r.next().ok_or_else(bad)?;
        let e = self.engine.as_ref();

        if flags & 0x01 != 0 {
            let e = e.ok_or_else(bad)?;
            let off = auth_params.as_ptr() as usize - raw.as_ptr() as usize;
            let mut copy = raw.to_vec();
            copy[off..off + auth_params.len()].fill(0);
            if usm::sign(v3.auth, &e.auth_key, &copy) != auth_params {
                bail!("SNMPv3: the response failed authentication");
            }
        }
        let scoped = if flags & 0x02 != 0 {
            let e = e.ok_or_else(bad)?;
            if data_tag != 0x04 {
                return Err(bad());
            }
            usm::decrypt(v3.privacy, &e.priv_key, boots, time, priv_params, data)?
        } else {
            tlv(data_tag, data)
        };
        let (_, scoped) = Reader::new(&scoped)
            .next()
            .ok_or_else(|| anyhow!("SNMPv3: could not decrypt the response"))?;
        let mut s = Reader::new(scoped);
        let _ctx_engine = s.next().ok_or_else(bad)?;
        let _ctx_name = s.next().ok_or_else(bad)?;
        let (ptag, body) = s.next().ok_or_else(bad)?;
        let _ = engine_id;
        Ok(V3Reply {
            boots,
            time,
            pdu: parse_pdu(ptag, body).ok_or_else(bad)?,
        })
    }
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn v3_envelope(msg_id: i32, flags: u8, usm_oct: &[u8], data: &[u8]) -> Vec<u8> {
    let global = tlv(
        0x30,
        &[int(msg_id as i64), int(65507), tlv(0x04, &[flags]), int(3)].concat(),
    );
    tlv(
        0x30,
        &[int(3), global, usm_oct.to_vec(), data.to_vec()].concat(),
    )
}

fn v3_msg_id(b: &[u8]) -> Option<i64> {
    let (_, outer) = Reader::new(b).next()?;
    let mut r = Reader::new(outer);
    let (_, ver) = r.next()?;
    if decode_int(ver) != 3 {
        return None;
    }
    let (_, global) = r.next()?;
    let (_, id) = Reader::new(global).next()?;
    Some(decode_int(id))
}

fn v3_engine(b: &[u8]) -> Option<(Vec<u8>, i64, i64)> {
    let (_, outer) = Reader::new(b).next()?;
    let mut r = Reader::new(outer);
    r.next()?;
    r.next()?;
    let (_, usm_bytes) = r.next()?;
    let (_, seq) = Reader::new(usm_bytes).next()?;
    let mut u = Reader::new(seq);
    let (_, id) = u.next()?;
    let (_, boots) = u.next()?;
    let (_, time) = u.next()?;
    Some((id.to_vec(), decode_int(boots), decode_int(time)))
}

fn parse_community(buf: &[u8]) -> Option<Pdu> {
    let (tag, msg) = Reader::new(buf).next()?;
    if tag != 0x30 {
        return None;
    }
    let mut r = Reader::new(msg);
    let (_, ver) = r.next()?;
    if decode_int(ver) > 1 {
        return None;
    }
    let _community = r.next()?;
    let (ptag, body) = r.next()?;
    if ptag != PDU_RESPONSE {
        return None;
    }
    parse_pdu(ptag, body)
}

// ═══ High-level queries ══════════════════════════════════════════════════════

/// Read the system group with an explicit security setting.
pub async fn system_info(ip: IpAddr, sec: &Security, wait: Duration) -> Result<SnmpInfo> {
    let oids: Vec<Vec<u32>> = OIDS.iter().map(|o| o.to_vec()).collect();
    let mut s = Session::new(ip, sec.clone(), wait).await?.with_retries(0);
    // v1 agents fail the whole request if one OID is missing; ask one by one then.
    let vbs = match s.get(&oids).await {
        Ok(v) => v,
        Err(e) if matches!(sec, Security::V1(_)) && e.to_string().contains("error") => {
            let mut all = Vec::new();
            for o in &oids {
                if let Ok(v) = s.get(std::slice::from_ref(o)).await {
                    all.extend(v);
                }
            }
            all
        }
        Err(e) => return Err(e),
    };
    info_from(&vbs).ok_or_else(|| anyhow!("the agent returned no system information"))
}

/// Query a host's system group with `community`, trying SNMP v2c then v1.
pub async fn query(ip: IpAddr, community: &str, wait: Duration) -> Option<SnmpInfo> {
    for sec in [
        Security::V2c(community.to_string()),
        Security::V1(community.to_string()),
    ] {
        if let Ok(info) = system_info(ip, &sec, wait / 2).await {
            return Some(info);
        }
    }
    None
}

/// Read a router's or switch's IPv4 ARP table: (IP, MAC) pairs it currently knows.
pub async fn arp_table(ip: IpAddr, sec: &Security, wait: Duration) -> Result<Vec<(Ipv4Addr, Mac)>> {
    let mut s = Session::new(ip, sec.clone(), wait).await?;
    let mut out = Vec::new();
    for o in s.walk(ARP_OLD, 20_000).await.unwrap_or_default() {
        // ipNetToMediaPhysAddress.<ifIndex>.<a>.<b>.<c>.<d>
        if let (Value::Bytes(b), [.., a, bb, c, d]) = (&o.1, o.0.as_slice()) {
            push_arp(&mut out, [*a, *bb, *c, *d], b);
        }
    }
    if out.is_empty() {
        for o in s.walk(ARP_NEW, 20_000).await? {
            // ipNetToPhysicalPhysAddress.<ifIndex>.<type=1>.<len=4>.<a>.<b>.<c>.<d>
            if let (Value::Bytes(b), [.., 1, 4, a, bb, c, d]) = (&o.1, o.0.as_slice()) {
                push_arp(&mut out, [*a, *bb, *c, *d], b);
            }
        }
    }
    Ok(out)
}

fn push_arp(out: &mut Vec<(Ipv4Addr, Mac)>, ip: [u32; 4], mac: &[u8]) {
    if ip.iter().any(|x| *x > 255) || mac.len() != 6 {
        return;
    }
    let ip = Ipv4Addr::new(ip[0] as u8, ip[1] as u8, ip[2] as u8, ip[3] as u8);
    let mac = Mac(mac.try_into().expect("checked length"));
    if mac.is_valid_unicast() && !out.iter().any(|(i, _)| *i == ip) {
        out.push((ip, mac));
    }
}

/// "3d 4h 12m" style uptime.
pub fn format_uptime(secs: u64) -> String {
    let (d, h, m) = (secs / 86400, (secs % 86400) / 3600, (secs % 3600) / 60);
    match (d, h) {
        (0, 0) => format!("{m}m"),
        (0, _) => format!("{h}h {m}m"),
        _ => format!("{d}d {h}h {m}m"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_known_request() {
        assert_eq!(oid(SYS_DESCR), vec![0x06, 0x08, 0x2B, 6, 1, 2, 1, 1, 1, 0]);
        assert_eq!(int(1), vec![0x02, 0x01, 0x01]);
        assert_eq!(int(128), vec![0x02, 0x02, 0x00, 0x80]);
        assert_eq!(int(-1), vec![0x02, 0x01, 0xFF]);
        assert_eq!(decode_int(&[0xFF]), -1);
        assert_eq!(decode_int(&[0x00, 0x80]), 128);
        assert_eq!(
            oid(&[1, 3, 6, 1, 4, 1, 311]),
            vec![0x06, 0x07, 0x2B, 6, 1, 4, 1, 0x82, 0x37]
        );
        let req = build_get(1, "public", 1);
        assert_eq!(req[0], 0x30);
        assert_eq!(&req[2..5], &[0x02, 0x01, 0x01]);
        assert_eq!(&req[5..13], b"\x04\x06public");
    }

    #[test]
    fn long_lengths() {
        let body = vec![0u8; 300];
        let t = tlv(0x04, &body);
        assert_eq!(&t[..4], &[0x04, 0x82, 0x01, 0x2C]);
        let mut r = Reader::new(&t);
        assert_eq!(r.next().unwrap().1.len(), 300);
    }

    fn response(rid: i32, error: i64) -> Vec<u8> {
        let vb = |o: &[u32], v: Vec<u8>| tlv(0x30, &[oid(o), v].concat());
        let varbinds = [
            vb(SYS_DESCR, tlv(0x04, b"HP LaserJet Pro M404dn\r\n")),
            vb(SYS_UPTIME, tlv(0x43, &[0x01, 0x00, 0x00, 0x00])),
            vb(SYS_CONTACT, tlv(0x80, &[])),
            vb(SYS_NAME, tlv(0x04, b"NPI3A2F11")),
            vb(SYS_LOCATION, tlv(0x04, b"Office")),
        ]
        .concat();
        let pdu = tlv(
            0xA2,
            &[int(rid as i64), int(error), int(0), tlv(0x30, &varbinds)].concat(),
        );
        tlv(0x30, &[int(1), tlv(0x04, b"public"), pdu].concat())
    }

    #[test]
    fn parses_response() {
        let info = parse_response(&response(0x1234, 0), 0x1234).unwrap();
        assert_eq!(info.description.as_deref(), Some("HP LaserJet Pro M404dn"));
        assert_eq!(info.name.as_deref(), Some("NPI3A2F11"));
        assert_eq!(info.location.as_deref(), Some("Office"));
        assert_eq!(info.contact, None);
        assert_eq!(info.uptime_secs, Some(0x0100_0000 / 100));
        assert!(parse_response(&response(0x1234, 0), 0x9999).is_none());
        assert!(parse_response(&response(0x1234, 2), 0x1234).is_none());
        assert!(parse_response(&[0x30, 0x05, 1, 2], 1).is_none());
    }

    #[test]
    fn rfc3414_key_localization() {
        // RFC 3414 A.3.1 / A.3.2: password "maplesyrup", engine 00..02.
        let engine = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
        let md5 = usm::localized_key(AuthProtocol::Md5, "maplesyrup", &engine).unwrap();
        assert_eq!(
            md5,
            [
                0x52, 0x6f, 0x5e, 0xed, 0x9f, 0xcc, 0xe2, 0x6f, 0x89, 0x64, 0xc2, 0x93, 0x07, 0x87,
                0xd8, 0x2b
            ]
        );
        let sha = usm::localized_key(AuthProtocol::Sha1, "maplesyrup", &engine).unwrap();
        assert_eq!(
            sha,
            [
                0x66, 0x95, 0xfe, 0xbc, 0x92, 0x88, 0xe3, 0x62, 0x82, 0x23, 0x5f, 0xc7, 0x15, 0x1f,
                0x12, 0x84, 0x97, 0xb3, 0x8f, 0x3f
            ]
        );
        assert!(usm::localized_key(AuthProtocol::Sha1, "short", &engine).is_err());
    }

    #[test]
    fn privacy_roundtrips() {
        let key = (0u8..32).collect::<Vec<_>>();
        let plain = b"\x30\x0b\x04\x00\x04\x00\xa0\x05hello".to_vec();
        for p in [PrivProtocol::Des, PrivProtocol::Aes128] {
            let (c, params) = usm::encrypt(p, &key, 7, 1234, 99, &plain).unwrap();
            assert_ne!(c[..plain.len()], plain[..]);
            let back = usm::decrypt(p, &key, 7, 1234, &params, &c).unwrap();
            assert_eq!(&back[..plain.len()], &plain[..]);
        }
    }

    #[test]
    fn protocol_names() {
        assert_eq!(
            "SHA-256".parse::<AuthProtocol>().unwrap(),
            AuthProtocol::Sha256
        );
        assert_eq!("aes".parse::<PrivProtocol>().unwrap(), PrivProtocol::Aes128);
        assert!("rc4".parse::<PrivProtocol>().is_err());
        let v3 = V3 {
            user: "u".into(),
            auth: AuthProtocol::Sha1,
            auth_pass: "secret-pass".into(),
            privacy: PrivProtocol::None,
            priv_pass: String::new(),
        };
        assert!(!format!("{v3:?}").contains("secret-pass"));
    }

    #[test]
    fn uptime_format() {
        assert_eq!(format_uptime(59), "0m");
        assert_eq!(format_uptime(3 * 3600 + 120), "3h 2m");
        assert_eq!(format_uptime(2 * 86400 + 3600), "2d 1h 0m");
    }
}
