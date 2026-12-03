/// Binary file frames share the remote WebSocket with terminal bytes.
/// A frame starts with "LTF1". Anything else stays terminal input or output.
pub const FILE_FRAME_UPLOAD: u8 = 1;
pub const FILE_FRAME_DOWNLOAD: u8 = 2;
pub const FILE_FRAME_MAX_ID: usize = 64;
pub const FILE_FRAME_MAGIC: &[u8; 4] = b"LTF1";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UploadFrame {
    pub request_id: String,
    pub upload_id: String,
    pub offset: u64,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownloadFrame {
    pub request_id: String,
    pub sequence: u64,
    pub payload: Vec<u8>,
}

pub fn is_file_frame(payload: &[u8]) -> bool {
    payload.len() >= FILE_FRAME_MAGIC.len() && &payload[..FILE_FRAME_MAGIC.len()] == FILE_FRAME_MAGIC
}

pub fn encode_upload_frame(
    request_id: &str,
    upload_id: &str,
    offset: u64,
    payload: &[u8],
) -> Result<Vec<u8>, String> {
    validate_frame_id(request_id)?;
    validate_frame_id(upload_id)?;
    let mut frame = Vec::with_capacity(
        FILE_FRAME_MAGIC.len() + 1 + 4 + request_id.len() + upload_id.len() + 8 + payload.len(),
    );
    frame.extend_from_slice(FILE_FRAME_MAGIC);
    frame.push(FILE_FRAME_UPLOAD);
    append_frame_id(&mut frame, request_id);
    append_frame_id(&mut frame, upload_id);
    frame.extend_from_slice(&offset.to_be_bytes());
    frame.extend_from_slice(payload);
    Ok(frame)
}

pub fn encode_download_frame(
    request_id: &str,
    sequence: u64,
    payload: &[u8],
) -> Result<Vec<u8>, String> {
    validate_frame_id(request_id)?;
    let mut frame =
        Vec::with_capacity(FILE_FRAME_MAGIC.len() + 1 + 2 + request_id.len() + 8 + payload.len());
    frame.extend_from_slice(FILE_FRAME_MAGIC);
    frame.push(FILE_FRAME_DOWNLOAD);
    append_frame_id(&mut frame, request_id);
    frame.extend_from_slice(&sequence.to_be_bytes());
    frame.extend_from_slice(payload);
    Ok(frame)
}

pub fn parse_upload_frame(payload: &[u8]) -> Option<UploadFrame> {
    let rest = frame_header(payload, FILE_FRAME_UPLOAD)?;
    let (request_id, rest) = take_frame_id(rest)?;
    let (upload_id, rest) = take_frame_id(rest)?;
    if rest.len() < 8 {
        return None;
    }
    let offset = u64::from_be_bytes(rest[..8].try_into().ok()?);
    Some(UploadFrame {
        request_id,
        upload_id,
        offset,
        payload: rest[8..].to_vec(),
    })
}

pub fn parse_download_frame(payload: &[u8]) -> Option<DownloadFrame> {
    let rest = frame_header(payload, FILE_FRAME_DOWNLOAD)?;
    let (request_id, rest) = take_frame_id(rest)?;
    if rest.len() < 8 {
        return None;
    }
    let sequence = u64::from_be_bytes(rest[..8].try_into().ok()?);
    Some(DownloadFrame {
        request_id,
        sequence,
        payload: rest[8..].to_vec(),
    })
}

fn frame_header(payload: &[u8], kind: u8) -> Option<&[u8]> {
    if payload.len() < FILE_FRAME_MAGIC.len() + 1
        || &payload[..FILE_FRAME_MAGIC.len()] != FILE_FRAME_MAGIC
    {
        return None;
    }
    if payload[FILE_FRAME_MAGIC.len()] != kind {
        return None;
    }
    Some(&payload[FILE_FRAME_MAGIC.len() + 1..])
}

fn append_frame_id(frame: &mut Vec<u8>, id: &str) {
    frame.extend_from_slice(&(id.len() as u16).to_be_bytes());
    frame.extend_from_slice(id.as_bytes());
}

fn take_frame_id(payload: &[u8]) -> Option<(String, &[u8])> {
    if payload.len() < 2 {
        return None;
    }
    let size = u16::from_be_bytes([payload[0], payload[1]]) as usize;
    if size == 0 || size > FILE_FRAME_MAX_ID || payload.len() < 2 + size {
        return None;
    }
    let id = String::from_utf8(payload[2..2 + size].to_vec()).ok()?;
    Some((id, &payload[2 + size..]))
}

fn validate_frame_id(id: &str) -> Result<(), String> {
    if id.is_empty() || id.len() > FILE_FRAME_MAX_ID {
        return Err("invalid file frame".to_string());
    }
    Ok(())
}
