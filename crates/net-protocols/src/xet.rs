use crate::BODY_LIMIT;
use anyhow::{Context, Result, bail, ensure};
use net_client::{Destination, client};
use serde_json::Value;
use std::collections::HashMap;

pub fn lz4_frame(input: &[u8], limit: usize) -> Result<Vec<u8>> {
    const CUT: &str = "the LZ4 data is cut short";
    fn take<'a>(input: &mut &'a [u8], count: usize) -> Result<&'a [u8]> {
        let (head, tail) = input.split_at_checked(count).context(CUT)?;
        *input = tail;
        Ok(head)
    }
    fn length(input: &mut &[u8], start: usize) -> Result<usize> {
        let mut total = start;
        if start == 15 {
            loop {
                let byte = take(input, 1)?[0];
                total += byte as usize;
                if byte != 255 {
                    break;
                }
            }
        }
        Ok(total)
    }
    let mut input = input;
    ensure!(take(&mut input, 4)? == [0x04, 0x22, 0x4d, 0x18], "not an LZ4 frame");
    let flags = take(&mut input, 2)?[0];
    ensure!(flags >> 6 == 1, "an unknown LZ4 frame version");
    let header = if flags & 8 != 0 { 8 } else { 0 } + if flags & 1 != 0 { 4 } else { 0 } + 1;
    take(&mut input, header)?;
    let mut out = Vec::new();
    loop {
        let word = u32::from_le_bytes(take(&mut input, 4)?.try_into()?);
        if word == 0 {
            return Ok(out);
        }
        let mut block = take(&mut input, (word & 0x7fff_ffff) as usize)?;
        if flags & 16 != 0 {
            take(&mut input, 4)?;
        }
        if word & 0x8000_0000 != 0 {
            out.extend_from_slice(block);
            ensure!(out.len() <= limit, "the LZ4 data is longer than announced");
            continue;
        }
        while !block.is_empty() {
            let token = take(&mut block, 1)?[0] as usize;
            let literals = length(&mut block, token >> 4)?;
            out.extend_from_slice(take(&mut block, literals)?);
            ensure!(out.len() <= limit, "the LZ4 data is longer than announced");
            if block.is_empty() {
                break;
            }
            let offset = u16::from_le_bytes(take(&mut block, 2)?.try_into()?) as usize;
            let count = length(&mut block, token & 15)? + 4;
            ensure!(offset > 0 && offset <= out.len(), "a bad LZ4 offset");
            ensure!(out.len() + count <= limit, "the LZ4 data is longer than announced");
            let start = out.len() - offset;
            for i in 0..count {
                out.push(out[start + i]);
            }
        }
    }
}

fn ungroup(grouped: &[u8]) -> Vec<u8> {
    let (whole, rest) = (grouped.len() / 4, grouped.len() % 4);
    let mut out = vec![0; grouped.len()];
    let mut next = grouped.iter();
    for group in 0..4 {
        for i in 0..whole + usize::from(group < rest) {
            out[i * 4 + group] = *next.next().unwrap_or(&0);
        }
    }
    out
}

pub fn chunks(mut xorb: &[u8]) -> Result<Vec<Vec<u8>>> {
    let small = |b: &[u8]| u32::from_le_bytes([b[0], b[1], b[2], 0]) as usize;
    let mut out = Vec::new();
    while !xorb.is_empty() {
        let (head, rest) = xorb.split_at_checked(8).context("a chunk header is cut short")?;
        ensure!(head[0] == 0, "an unknown chunk version {}", head[0]);
        let (packed, unpacked) = (small(&head[1..4]), small(&head[5..8]));
        ensure!(unpacked <= 128 * 1024, "a chunk larger than allowed");
        let (data, rest) = rest.split_at_checked(packed).context("a chunk is cut short")?;
        let chunk = match head[4] {
            0 => data.to_vec(),
            1 => lz4_frame(data, unpacked)?,
            2 => ungroup(&lz4_frame(data, unpacked)?),
            other => bail!("unknown chunk compression {other}"),
        };
        ensure!(chunk.len() == unpacked, "a chunk has the wrong length");
        out.push(chunk);
        xorb = rest;
    }
    Ok(out)
}

fn number(value: &Value) -> Result<usize> {
    value.as_u64().map(|n| n as usize).context("a number is missing")
}

fn parts(mut body: &[u8], lengths: &[usize]) -> Result<Vec<Vec<u8>>> {
    lengths
        .iter()
        .map(|&length| {
            let start = body.windows(4).position(|w| w == b"\r\n\r\n").context("a part without headers")? + 4;
            let part = body.get(start..start + length).context("a part is cut short")?.to_vec();
            body = &body[start + length..];
            Ok(part)
        })
        .collect()
}

async fn get(url: &str, headers: &[(&str, &str)]) -> Result<Vec<u8>> {
    let mut request = client(Destination::Public).get(url);
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let response = net_client::ensure_success(request.send().await?).await?;
    net_client::read_limited(response, BODY_LIMIT).await
}

async fn json(url: &str, token: Option<&str>) -> Result<Value> {
    let bearer = token.map(|t| format!("Bearer {t}"));
    let headers: Vec<(&str, &str)> = bearer.iter().map(|b| ("authorization", b.as_str())).collect();
    Ok(serde_json::from_slice(&get(url, &headers).await?)?)
}

pub struct Repository<'a> {
    pub kind: &'a str,
    pub name: &'a str,
    pub revision: &'a str,
    pub token: Option<&'a str>,
}

impl Repository<'_> {
    pub async fn file_id(&self, path: &str) -> Result<String> {
        let folder = path.rsplit_once('/').map_or("", |(folder, _)| folder);
        let url = format!("https://huggingface.co/api/{}/{}/tree/{}/{folder}", self.kind, self.name, self.revision);
        json(url.trim_end_matches('/'), self.token)
            .await?
            .as_array()
            .and_then(|files| files.iter().find(|f| f["path"].as_str() == Some(path)))
            .and_then(|f| f["xetHash"].as_str())
            .map(String::from)
            .with_context(|| format!("{path} is not a file stored with Xet"))
    }

    pub async fn download(&self, path: &str) -> Result<Vec<u8>> {
        let id = self.file_id(path).await?;
        let url = format!("https://huggingface.co/api/{}/{}/xet-read-token/{}", self.kind, self.name, self.revision);
        let access = json(&url, self.token).await?;
        let cas = access["casUrl"].as_str().context("no storage address")?;
        ensure!(cas.starts_with("https://"), "the storage address is not HTTPS");
        let token = access["accessToken"].as_str().context("no storage token")?;
        let plan = json(&format!("{cas}/v2/reconstructions/{id}"), Some(token)).await?;
        assemble(&plan).await
    }
}

async fn assemble(plan: &Value) -> Result<Vec<u8>> {
    let mut have: HashMap<(String, usize), Vec<u8>> = HashMap::new();
    for (xorb, fetches) in plan["xorbs"].as_object().context("no list of blobs")? {
        for fetch in fetches.as_array().context("no fetch list")? {
            let url = fetch["url"].as_str().context("no address for a blob")?;
            ensure!(url.starts_with("https://"), "a blob address is not HTTPS");
            let ranges = fetch["ranges"].as_array().context("no ranges")?;
            let mut spans = Vec::new();
            let mut lengths = Vec::new();
            for range in ranges {
                let (start, end) = (number(&range["bytes"]["start"])?, number(&range["bytes"]["end"])?);
                ensure!(end >= start && end - start < BODY_LIMIT, "a bad byte range");
                spans.push(format!("{start}-{end}"));
                lengths.push(end - start + 1);
            }
            let body = get(url, &[("range", &format!("bytes={}", spans.join(",")))]).await?;
            let pieces = if ranges.len() == 1 { vec![body] } else { parts(&body, &lengths)? };
            for (range, piece) in ranges.iter().zip(pieces) {
                let first = number(&range["chunks"]["start"])?;
                for (i, chunk) in chunks(&piece)?.into_iter().enumerate() {
                    have.insert((xorb.clone(), first + i), chunk);
                }
            }
        }
    }
    let mut file = Vec::new();
    let mut skip = number(&plan["offset_into_first_range"])?;
    for term in plan["terms"].as_array().context("no list of parts")? {
        let xorb = term["hash"].as_str().context("a part without a blob")?.to_string();
        let mut length = 0;
        let start = file.len();
        for index in number(&term["range"]["start"])?..number(&term["range"]["end"])? {
            let chunk = have.get(&(xorb.clone(), index)).context("a chunk was not delivered")?;
            length += chunk.len();
            ensure!(file.len() + chunk.len() <= BODY_LIMIT, "the file is larger than is accepted");
            file.extend_from_slice(chunk);
        }
        ensure!(length == number(&term["unpacked_length"])?, "a part has the wrong length");
        if skip > 0 {
            let drop = skip.min(file.len() - start);
            file.drain(start..start + drop);
            skip -= drop;
        }
    }
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_compressed_and_grouped_chunks() {
        let frame = [4, 0x22, 0x4d, 0x18, 0x40, 0x40, 0, 6, 0, 0, 0, 0x35, b'a', b'b', b'c', 3, 0, 0, 0, 0, 0];
        assert_eq!(lz4_frame(&frame, 100).unwrap(), b"abcabcabcabc");
        assert!(lz4_frame(&frame, 5).is_err());
        assert_eq!(ungroup(&[1, 5, 9, 2, 6, 10, 3, 7, 4, 8]), [1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
        let chunk = [0, 2, 0, 0, 0, 2, 0, 0, b'h', b'i'];
        assert_eq!(chunks(&chunk).unwrap(), vec![b"hi".to_vec()]);
    }
}
