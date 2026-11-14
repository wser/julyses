use std::collections::HashMap;
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

const MAX_CHUNK: usize = 64 * 1024;
#[wasm_bindgen]
pub struct JULYSESEngine { results: HashMap<u32, Zeroizing<Vec<u8>>>, streams: HashMap<u32, julyses_core::StreamCipher>, next: u32, next_stream: u32 }

#[wasm_bindgen]
impl JULYSESEngine {
    #[wasm_bindgen(constructor)] pub fn new() -> Self { Self { results: HashMap::new(), streams: HashMap::new(), next: 1, next_stream: 1 } }
    #[wasm_bindgen(js_name = encrypt)]
    pub fn encrypt(&mut self, data: Vec<u8>, password: Vec<u8>, context: String) -> Result<Vec<u8>, JsValue> {
        let data = Zeroizing::new(data); let password = Zeroizing::new(password);
        julyses_core::encrypt(&data, &password, context.as_bytes()).map_err(|_| JsValue::from_str("ENCRYPT_FAILED"))
    }
    #[wasm_bindgen(js_name = decryptToHandle)]
    pub fn decrypt_to_handle(&mut self, envelope: Vec<u8>, password: Vec<u8>, context: String) -> Result<u32, JsValue> {
        let envelope = Zeroizing::new(envelope); let password = Zeroizing::new(password);
        let plain = julyses_core::decrypt(&envelope, &password, context.as_bytes()).map_err(|_| JsValue::from_str("DECRYPT_FAILED"))?;
        let id = self.alloc(); self.results.insert(id, plain); Ok(id)
    }
    #[wasm_bindgen(js_name = createStream)]
    pub fn create_stream(&mut self, master_key: Vec<u8>, stream_id: Vec<u8>, context_prefix: String) -> Result<u32, JsValue> {
        let master_key = Zeroizing::new(master_key);
        let stream = julyses_core::StreamCipher::new(&master_key, &stream_id, context_prefix.as_bytes()).map_err(|_| JsValue::from_str("STREAM_INIT_FAILED"))?;
        let id = self.alloc_stream(); self.streams.insert(id, stream); Ok(id)
    }
    #[wasm_bindgen(js_name = streamEncrypt)]
    pub fn stream_encrypt(&mut self, id: u32, sequence: u32, data: Vec<u8>, context: String) -> Result<Vec<u8>, JsValue> {
        let data = Zeroizing::new(data);
        let stream = self.streams.get_mut(&id).ok_or_else(|| JsValue::from_str("INVALID_STREAM_HANDLE"))?;
        stream.encrypt_chunk(sequence as u64, &data, context.as_bytes()).map_err(|_| JsValue::from_str("STREAM_ENCRYPT_FAILED"))
    }
    #[wasm_bindgen(js_name = streamDecrypt)]
    pub fn stream_decrypt(&mut self, id: u32, sequence: u32, envelope: Vec<u8>, context: String) -> Result<Vec<u8>, JsValue> {
        let envelope = Zeroizing::new(envelope);
        let stream = self.streams.get_mut(&id).ok_or_else(|| JsValue::from_str("INVALID_STREAM_HANDLE"))?;
        let plain = stream.decrypt_chunk(sequence as u64, &envelope, context.as_bytes()).map_err(|_| JsValue::from_str("STREAM_DECRYPT_FAILED"))?;
        Ok(plain.to_vec())
    }
    #[wasm_bindgen(js_name = closeStream)]
    pub fn close_stream(&mut self, id: u32) -> bool { self.streams.remove(&id).is_some() }
    #[wasm_bindgen(js_name = resultLength)]
    pub fn result_length(&self, id: u32) -> Result<u32, JsValue> {
        let value = self.results.get(&id).ok_or_else(|| JsValue::from_str("INVALID_HANDLE"))?;
        u32::try_from(value.len()).map_err(|_| JsValue::from_str("RESULT_TOO_LARGE"))
    }
    #[wasm_bindgen(js_name = readResult)]
    pub fn read_result(&self, id: u32, offset: u32, size: u32) -> Result<Vec<u8>, JsValue> {
        let value = self.results.get(&id).ok_or_else(|| JsValue::from_str("INVALID_HANDLE"))?;
        let start = offset as usize; let size = size as usize;
        if size == 0 || size > MAX_CHUNK || start > value.len() { return Err(JsValue::from_str("INVALID_RANGE")); }
        Ok(value[start..start.saturating_add(size).min(value.len())].to_vec())
    }
    #[wasm_bindgen(js_name = release)] pub fn release(&mut self, id: u32) -> bool { self.results.remove(&id).is_some() }
    #[wasm_bindgen(js_name = lock)] pub fn lock(&mut self) { self.results.clear(); self.streams.clear(); }
}
impl JULYSESEngine { fn alloc(&mut self) -> u32 { loop { let id = self.next.max(1); self.next = id.wrapping_add(1).max(1); if !self.results.contains_key(&id) { return id; } } } fn alloc_stream(&mut self) -> u32 { loop { let id = self.next_stream.max(1); self.next_stream = id.wrapping_add(1).max(1); if !self.streams.contains_key(&id) { return id; } } } }
