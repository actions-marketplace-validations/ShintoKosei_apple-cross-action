// SPDX-License-Identifier: Apache-2.0
//! HTTP Range + XAR TOC Partial Fetcher (`apple-cross-core fetch-clt-range`).
//!
//! Zero-C-dep HTTP `Range` downloader with pure-Rust XAR (`xar!`) header/TOC
//! decompression (via `flate2` `zlib-rs`), automatic full-download fallback
//! when an origin does not support `206 Partial Content`, and strict streaming
//! SHA-256 verification.

use core_macho::constants::{safe_process_id, ENGINE_VERSION};
use flate2::read::ZlibDecoder;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct FetchRangeConfig {
    pub url: String,
    pub output: PathBuf,
    pub sha256: Option<String>,
    pub range_start: Option<u64>,
    pub range_end: Option<u64>,
    pub extract_prefixes: Vec<String>,
    pub fallback_full: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct XarTocFileEntry {
    pub path: String,
    pub offset: u64,
    pub length: u64,
}

#[derive(Debug, Serialize)]
pub struct FetchRangeReport {
    pub ok: bool,
    pub url: String,
    pub output: String,
    pub status: u16,
    pub range_used: bool,
    pub fallback_used: bool,
    pub range_start: Option<u64>,
    pub range_end: Option<u64>,
    pub bytes_written: u64,
    pub sha256: String,
    pub xar_toc_entries: usize,
    pub matched_xar_files: Vec<XarTocFileEntry>,
    pub elapsed_ms: f64,
}

/// Parse 28-byte big-endian XAR header (`xar!`) returning `(header_size, toc_compressed_len, toc_uncompressed_len)`.
pub fn parse_xar_header(header: &[u8]) -> Result<(u16, u64, u64), String> {
    if header.len() < 28 {
        return Err(format!("XAR header too short ({} bytes)", header.len()));
    }
    if &header[0..4] != b"xar!" {
        return Err(format!("Invalid XAR magic: {:?}", &header[0..4]));
    }
    let header_size = u16::from_be_bytes([header[4], header[5]]);
    let toc_comp_len = u64::from_be_bytes(header[8..16].try_into().unwrap());
    let toc_uncomp_len = u64::from_be_bytes(header[16..24].try_into().unwrap());
    if header_size < 28 || toc_comp_len == 0 {
        return Err("Malformed XAR header dimensions".to_string());
    }
    Ok((header_size, toc_comp_len, toc_uncomp_len))
}

/// Decompress a zlib-compressed XAR TOC XML blob and extract `<file>` name/offset/length entries.
pub fn parse_xar_toc_zlib(compressed_toc: &[u8]) -> Result<Vec<XarTocFileEntry>, String> {
    let mut dec = ZlibDecoder::new(compressed_toc);
    let mut xml = String::new();
    dec.read_to_string(&mut xml)
        .map_err(|e| format!("Failed decompressing XAR TOC: {e}"))?;
    Ok(extract_xar_toc_entries_from_xml(&xml))
}

fn extract_tag_text<'a>(block: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = block.find(&open)? + open.len();
    let end = block[start..].find(&close)?;
    Some(block[start..start + end].trim())
}

pub fn extract_xar_toc_entries_from_xml(xml: &str) -> Vec<XarTocFileEntry> {
    let mut entries = Vec::new();
    let mut pos = 0usize;
    let bytes = xml.as_bytes();
    let mut dir_stack: Vec<String> = Vec::new();

    while pos < bytes.len() {
        let Some(lt_rel) = xml[pos..].find('<') else {
            break;
        };
        let tag_start = pos + lt_rel;
        let Some(gt_rel) = xml[tag_start..].find('>') else {
            break;
        };
        let tag_end = tag_start + gt_rel + 1;
        let tag_inner = xml[tag_start + 1..tag_end - 1].trim();

        if tag_inner == "/file" {
            dir_stack.pop();
            pos = tag_end;
            continue;
        }
        if tag_inner == "file" || tag_inner.starts_with("file ") {
            // Find next <file or </file to read this node's immediate metadata
            let next_file = xml[tag_end..].find("<file").unwrap_or(xml.len() - tag_end);
            let next_close = xml[tag_end..].find("</file>").unwrap_or(xml.len() - tag_end);
            let seg_len = next_file.min(next_close);
            let seg = &xml[tag_end..tag_end + seg_len];

            let name = extract_tag_text(seg, "name").unwrap_or("").to_string();
            let ftype = extract_tag_text(seg, "type").unwrap_or("file");
            let full_path = if dir_stack.is_empty() {
                name.clone()
            } else {
                format!("{}/{name}", dir_stack.join("/"))
            };
            dir_stack.push(name);

            if ftype == "file" {
                if let Some(data_idx) = seg.find("<data>") {
                    let data_seg = &seg[data_idx..];
                    let off = extract_tag_text(data_seg, "offset")
                        .and_then(|v| v.parse::<u64>().ok());
                    let len = extract_tag_text(data_seg, "length")
                        .and_then(|v| v.parse::<u64>().ok());
                    if let (Some(offset), Some(length)) = (off, len) {
                        entries.push(XarTocFileEntry {
                            path: full_path,
                            offset,
                            length,
                        });
                    }
                }
            }
            pos = tag_end;
            continue;
        }
        pos = tag_end;
    }
    entries
}

struct HttpResponse {
    status: u16,
    body: Vec<u8>,
}

fn parse_http_url(url: &str) -> Result<(String, u16, String), String> {
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| format!("Expected http:// URL, got {url:?}"))?;
    let (host_port, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let (host, port) = if let Some((h, p)) = host_port.rsplit_once(':') {
        let port_num = p
            .parse::<u16>()
            .map_err(|_| format!("Invalid port in URL {url:?}"))?;
        (h.to_string(), port_num)
    } else {
        (host_port.to_string(), 80)
    };
    Ok((host, port, path.to_string()))
}

fn decode_chunked_body(raw: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < raw.len() {
        let Some(crlf) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let sz_str = String::from_utf8_lossy(&raw[pos..pos + crlf]);
        let sz_hex = sz_str.split(';').next().unwrap_or("").trim();
        let sz = usize::from_str_radix(sz_hex, 16)
            .map_err(|e| format!("Invalid chunked size {sz_hex:?}: {e}"))?;
        pos += crlf + 2;
        if sz == 0 {
            break;
        }
        if pos + sz > raw.len() {
            return Err("Truncated HTTP chunked body".to_string());
        }
        out.extend_from_slice(&raw[pos..pos + sz]);
        pos += sz;
        if pos + 2 <= raw.len() && &raw[pos..pos + 2] == b"\r\n" {
            pos += 2;
        }
    }
    Ok(out)
}

fn http_get_plain(url: &str, range: Option<(u64, u64)>, redirects: usize) -> Result<HttpResponse, String> {
    if redirects > 8 {
        return Err("Too many HTTP redirects".to_string());
    }
    let (host, port, path) = parse_http_url(url)?;
    let mut stream = TcpStream::connect((host.as_str(), port))
        .map_err(|e| format!("HTTP connect failed ({host}:{port}): {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(60)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));

    let mut req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nUser-Agent: apple-cross-core/{ENGINE_VERSION}\r\nConnection: close\r\n"
    );
    if let Some((start, end)) = range {
        req.push_str(&format!("Range: bytes={start}-{end}\r\n"));
    }
    req.push_str("\r\n");
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("HTTP write failed: {e}"))?;

    let mut raw = Vec::new();
    stream
        .read_to_end(&mut raw)
        .map_err(|e| format!("HTTP read failed: {e}"))?;

    let hdr_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "Malformed HTTP response (missing header terminator)".to_string())?;
    let hdr_str = String::from_utf8_lossy(&raw[..hdr_end]);
    let mut lines = hdr_str.lines();
    let status_line = lines.next().unwrap_or("");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| format!("Malformed HTTP status line: {status_line:?}"))?;

    let mut location: Option<String> = None;
    let mut is_chunked = false;
    for ln in lines {
        if let Some((k, v)) = ln.split_once(':') {
            if k.eq_ignore_ascii_case("location") {
                location = Some(v.trim().to_string());
            } else if k.eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            }
        }
    }

    if matches!(status, 301 | 302 | 307 | 308) {
        if let Some(loc) = location {
            if loc.starts_with("http://") {
                return http_get_plain(&loc, range, redirects + 1);
            }
            if loc.starts_with("https://") {
                return fetch_bytes_via_curl(&loc, range);
            }
        }
    }

    let body_raw = &raw[hdr_end + 4..];
    let body = if is_chunked {
        decode_chunked_body(body_raw)?
    } else {
        body_raw.to_vec()
    };
    Ok(HttpResponse { status, body })
}

fn parse_last_http_status(hdrs: &str) -> u16 {
    let mut status = 0u16;
    for ln in hdrs.lines() {
        let t = ln.trim();
        if t.starts_with("HTTP/") {
            if let Some(code) = t.split_whitespace().nth(1).and_then(|s| s.parse::<u16>().ok()) {
                status = code;
            }
        }
    }
    status
}

fn fetch_bytes_via_curl(url: &str, range: Option<(u64, u64)>) -> Result<HttpResponse, String> {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_hdr = core_macho::constants::safe_temp_dir().join(format!(
        "apple-cross-curl-hdr-{}-{stamp}.txt",
        safe_process_id()
    ));
    let tmp_body = core_macho::constants::safe_temp_dir().join(format!(
        "apple-cross-curl-body-{}-{stamp}.bin",
        safe_process_id()
    ));

    let curl_bin = if cfg!(windows) { "curl.exe" } else { "curl" };
    let mut cmd = Command::new(curl_bin);
    cmd.args(["-sS", "-L", "-D"])
        .arg(&tmp_hdr)
        .arg("-o")
        .arg(&tmp_body);
    if let Some((start, end)) = range {
        cmd.arg("-r").arg(format!("{start}-{end}"));
    }
    cmd.arg(url);

    let out = cmd
        .output()
        .map_err(|e| format!("Failed invoking {curl_bin} for {url}: {e}"))?;
    let hdr_text = fs::read_to_string(&tmp_hdr).unwrap_or_default();
    let body = fs::read(&tmp_body).unwrap_or_default();
    let _ = fs::remove_file(&tmp_hdr);
    let _ = fs::remove_file(&tmp_body);

    if !out.status.success() {
        return Err(format!(
            "curl failed for {url} (rc={:?}): {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let status = parse_last_http_status(&hdr_text);
    Ok(HttpResponse { status, body })
}

fn fetch_bytes(url: &str, range: Option<(u64, u64)>) -> Result<HttpResponse, String> {
    if url.starts_with("http://") {
        // Use direct pure-Rust TCP HTTP/1.1 when no proxy needed for localhost/127.0.0.1
        let is_local = url.starts_with("http://127.0.0.1")
            || url.starts_with("http://localhost")
            || url.starts_with("http://[::1]");
        let has_proxy = std::env::var("HTTP_PROXY")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .is_some();
        if is_local || !has_proxy {
            return http_get_plain(url, range, 0);
        }
    }
    fetch_bytes_via_curl(url, range)
}

fn sha256_hex_file(path: &Path) -> Result<(u64, String), String> {
    let mut fh = File::open(path)
        .map_err(|e| format!("Failed opening {} for SHA-256: {e}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    let mut total = 0u64;
    loop {
        let n = fh
            .read(&mut buf)
            .map_err(|e| format!("Failed reading {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok((total, hex))
}

pub fn run_fetch_clt_range(cfg: &FetchRangeConfig) -> Result<FetchRangeReport, String> {
    let t0 = Instant::now();
    if !cfg.url.starts_with("https://") && !cfg.url.starts_with("http://") {
        return Err(format!("Unsupported URL scheme: {:?}", cfg.url));
    }

    let mut range_start = cfg.range_start;
    let mut range_end = cfg.range_end;
    let mut xar_toc_entries = 0usize;
    let mut matched_xar_files: Vec<XarTocFileEntry> = Vec::new();
    let mut fallback_used = false;
    let mut range_used = false;

    // XAR header + TOC partial range probe when --extract-prefixes is requested without explicit range
    if !cfg.extract_prefixes.is_empty() && range_start.is_none() && range_end.is_none() {
        let hdr_resp = fetch_bytes(&cfg.url, Some((0, 27)))?;
        if hdr_resp.status == 206 && hdr_resp.body.len() >= 28 {
            if let Ok((hdr_sz, toc_comp_len, _)) = parse_xar_header(&hdr_resp.body) {
                let toc_start = hdr_sz as u64;
                let toc_end = toc_start + toc_comp_len - 1;
                let toc_resp = fetch_bytes(&cfg.url, Some((toc_start, toc_end)))?;
                if toc_resp.status == 206 {
                    if let Ok(entries) = parse_xar_toc_zlib(&toc_resp.body) {
                        xar_toc_entries = entries.len();
                        let heap_base = toc_start + toc_comp_len;
                        for ent in entries {
                            if cfg
                                .extract_prefixes
                                .iter()
                                .any(|p| ent.path.starts_with(p.as_str()) || ent.path.contains(p.as_str()))
                            {
                                matched_xar_files.push(ent);
                            }
                        }
                        if !matched_xar_files.is_empty() {
                            let min_off = matched_xar_files
                                .iter()
                                .map(|e| heap_base + e.offset)
                                .min()
                                .unwrap();
                            let max_end = matched_xar_files
                                .iter()
                                .map(|e| heap_base + e.offset + e.length)
                                .max()
                                .unwrap();
                            if max_end > min_off {
                                range_start = Some(min_off);
                                range_end = Some(max_end - 1);
                            }
                        }
                    }
                }
            }
        } else if cfg.fallback_full {
            fallback_used = true;
        }
    }

    let resp = if let (Some(rs), Some(re)) = (range_start, range_end) {
        if re < rs {
            return Err(format!("Invalid byte range: start={rs} > end={re}"));
        }
        let r = fetch_bytes(&cfg.url, Some((rs, re)))?;
        if r.status == 206 {
            range_used = true;
            r
        } else if r.status == 200 && cfg.fallback_full {
            fallback_used = true;
            r
        } else if cfg.fallback_full {
            fallback_used = true;
            fetch_bytes(&cfg.url, None)?
        } else {
            return Err(format!(
                "Server did not honor HTTP Range request (status={}); pass --fallback-full to allow full download",
                r.status
            ));
        }
    } else {
        fetch_bytes(&cfg.url, None)?
    };

    if resp.status != 200 && resp.status != 206 {
        return Err(format!(
            "HTTP fetch failed for {} with status {}",
            cfg.url, resp.status
        ));
    }

    if let Some(parent) = cfg.output.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("Failed creating {}: {e}", parent.display()))?;
        }
    }
    fs::write(&cfg.output, &resp.body)
        .map_err(|e| format!("Failed writing {}: {e}", cfg.output.display()))?;

    let (bytes_written, actual_sha256) = sha256_hex_file(&cfg.output)?;
    if let Some(ref exp) = cfg.sha256 {
        let exp_norm = exp.trim().to_ascii_lowercase();
        if !exp_norm.is_empty() && actual_sha256 != exp_norm {
            let _ = fs::remove_file(&cfg.output);
            return Err(format!(
                "SHA-256 mismatch for {}: expected {exp_norm}, got {actual_sha256}",
                cfg.output.display()
            ));
        }
    }

    Ok(FetchRangeReport {
        ok: true,
        url: cfg.url.clone(),
        output: cfg.output.to_string_lossy().into_owned(),
        status: resp.status,
        range_used,
        fallback_used,
        range_start,
        range_end,
        bytes_written,
        sha256: actual_sha256,
        xar_toc_entries,
        matched_xar_files,
        elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::ZlibEncoder;
    use flate2::Compression;
    use std::net::TcpListener;
    use std::thread;

    fn build_synthetic_xar(payload: &[u8]) -> Vec<u8> {
        let toc_xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
             <xar><toc>\
             <file id=\"1\"><type>directory</type><name>CLTools_macOSNMOS_SDK.pkg</name>\
             <file id=\"2\"><type>file</type><name>Payload</name>\
             <data><length>{}</length><offset>0</offset></data></file>\
             </file></toc></xar>",
            payload.len()
        );
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(toc_xml.as_bytes()).unwrap();
        let toc_comp = enc.finish().unwrap();

        let mut xar = Vec::new();
        xar.extend_from_slice(b"xar!");
        xar.extend_from_slice(&28u16.to_be_bytes());
        xar.extend_from_slice(&1u16.to_be_bytes());
        xar.extend_from_slice(&(toc_comp.len() as u64).to_be_bytes());
        xar.extend_from_slice(&(toc_xml.len() as u64).to_be_bytes());
        xar.extend_from_slice(&1u32.to_be_bytes());
        assert_eq!(xar.len(), 28);
        xar.extend_from_slice(&toc_comp);
        xar.extend_from_slice(payload);
        xar
    }

    fn spawn_mock_http_server(data: Vec<u8>, support_range: bool, requests: usize) -> (String, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            for _ in 0..requests {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let mut req_buf = [0u8; 2048];
                let n = stream.read(&mut req_buf).unwrap_or(0);
                let req_str = String::from_utf8_lossy(&req_buf[..n]);
                let mut req_range: Option<(usize, usize)> = None;
                for ln in req_str.lines() {
                    if let Some(rest) = ln.strip_prefix("Range: bytes=") {
                        if let Some((a, b)) = rest.trim().split_once('-') {
                            if let (Ok(s), Ok(e)) = (a.parse::<usize>(), b.parse::<usize>()) {
                                req_range = Some((s, e));
                            }
                        }
                    }
                }
                if support_range {
                    if let Some((s, e)) = req_range {
                        let end = e.min(data.len().saturating_sub(1));
                        let slice = &data[s..=end];
                        let hdr = format!(
                            "HTTP/1.1 206 Partial Content\r\nContent-Length: {}\r\nContent-Range: bytes {}-{}/{}\r\nConnection: close\r\n\r\n",
                            slice.len(),
                            s,
                            end,
                            data.len()
                        );
                        let _ = stream.write_all(hdr.as_bytes());
                        let _ = stream.write_all(slice);
                        continue;
                    }
                }
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    data.len()
                );
                let _ = stream.write_all(hdr.as_bytes());
                let _ = stream.write_all(&data);
            }
        });
        (format!("http://127.0.0.1:{}/clt.pkg", addr.port()), handle)
    }

    #[test]
    fn range_xar_partial_fetch_fallback_and_sha256_verification() {
        let tmp = std::env::temp_dir().join(format!(
            "apple-cross-fetch-test-{}-{}",
            safe_process_id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&tmp).unwrap();

        let pbzx_payload = b"pbzx_mock_payload_bytes_0123456789ABCDEF".to_vec();
        let xar_bytes = build_synthetic_xar(&pbzx_payload);

        // 1. XAR TOC partial range fetch via --extract-prefixes
        let (url1, h1) = spawn_mock_http_server(xar_bytes.clone(), true, 3);
        let out1 = tmp.join("payload.pbzx");
        let rep1 = run_fetch_clt_range(&FetchRangeConfig {
            url: url1,
            output: out1.clone(),
            sha256: None,
            range_start: None,
            range_end: None,
            extract_prefixes: vec!["CLTools_macOSNMOS_SDK.pkg/Payload".to_string()],
            fallback_full: true,
        })
        .unwrap();
        h1.join().unwrap();
        assert!(rep1.ok);
        assert_eq!(rep1.status, 206);
        assert!(rep1.range_used);
        assert_eq!(rep1.xar_toc_entries, 1);
        assert_eq!(fs::read(&out1).unwrap(), pbzx_payload);

        // 2. Fallback to full 200 OK when server ignores Range + strict SHA-256 check
        let (url2, h2) = spawn_mock_http_server(xar_bytes.clone(), false, 1);
        let out2 = tmp.join("full_fallback.pkg");
        let rep2 = run_fetch_clt_range(&FetchRangeConfig {
            url: url2,
            output: out2.clone(),
            sha256: None,
            range_start: Some(0),
            range_end: Some(15),
            extract_prefixes: Vec::new(),
            fallback_full: true,
        })
        .unwrap();
        h2.join().unwrap();
        assert!(rep2.ok);
        assert_eq!(rep2.status, 200);
        assert!(rep2.fallback_used);
        assert_eq!(fs::read(&out2).unwrap(), xar_bytes);

        // 3. SHA-256 mismatch rejects and deletes output
        let (url3, h3) = spawn_mock_http_server(pbzx_payload, true, 1);
        let out3 = tmp.join("bad_sha.bin");
        let err = run_fetch_clt_range(&FetchRangeConfig {
            url: url3,
            output: out3.clone(),
            sha256: Some("0".repeat(64)),
            range_start: Some(0),
            range_end: Some(10),
            extract_prefixes: Vec::new(),
            fallback_full: false,
        })
        .unwrap_err();
        h3.join().unwrap();
        assert!(err.contains("SHA-256 mismatch"));
        assert!(!out3.exists());

        let _ = fs::remove_dir_all(&tmp);
    }
}
