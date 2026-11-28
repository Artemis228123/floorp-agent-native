/**
 * Exact Firefox / Floorp Native Messaging binary framing.
 * Format: 4-byte unsigned 32-bit little-endian byte length followed by UTF-8 JSON payload.
 * Enforces Firefox's 1 MiB message limit strictly to prevent OOM / memory-exhaustion leaks.
 */

import { MAX_NATIVE_MESSAGE_BYTES } from '../protocol/schema.mjs';

export function encodeNativeMessage(payload, maxBytes = MAX_NATIVE_MESSAGE_BYTES) {
  const json = typeof payload === 'string' ? payload : JSON.stringify(payload);
  const body = Buffer.from(json, 'utf8');
  if (body.length > maxBytes) {
    throw new RangeError(`Native message exceeds ${maxBytes} bytes (${body.length} bytes)`);
  }
  const header = Buffer.allocUnsafe(4);
  header.writeUInt32LE(body.length, 0);
  return Buffer.concat([header, body]);
}

/**
 * Incremental streaming decoder for length-prefixed Native Messaging frames.
 * Handles arbitrary chunk splits, coalesced frames, and releases consumed buffers immediately.
 */
export class NativeMessageDecoder {
  #maxBytes;
  #buffer = Buffer.alloc(0);

  constructor(maxBytes = MAX_NATIVE_MESSAGE_BYTES) {
    this.#maxBytes = maxBytes;
  }

  get bufferedBytes() {
    return this.#buffer.length;
  }

  push(chunk) {
    const incoming = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    this.#buffer = this.#buffer.length === 0 ? incoming : Buffer.concat([this.#buffer, incoming]);

    const messages = [];
    while (this.#buffer.length >= 4) {
      const msgLen = this.#buffer.readUInt32LE(0);
      if (msgLen === 0 || msgLen > this.#maxBytes) {
        this.#buffer = Buffer.alloc(0);
        throw new RangeError(`Invalid Native Messaging frame length: ${msgLen} (max ${this.#maxBytes})`);
      }
      if (this.#buffer.length < 4 + msgLen) {
        break;
      }
      const slice = this.#buffer.subarray(4, 4 + msgLen);
      const parsed = JSON.parse(slice.toString('utf8'));
      messages.push(parsed);
      // Copy remainder into a fresh tight buffer so old slabs are eligible for GC immediately
      const remaining = this.#buffer.length - (4 + msgLen);
      this.#buffer = remaining > 0 ? Buffer.from(this.#buffer.subarray(4 + msgLen)) : Buffer.alloc(0);
    }
    return messages;
  }

  reset() {
    this.#buffer = Buffer.alloc(0);
  }
}

export function attachNativeMessagingStreams(inputStream, outputStream, onMessage, options = {}) {
  const decoder = new NativeMessageDecoder(options.maxBytes ?? MAX_NATIVE_MESSAGE_BYTES);
  const onData = async (chunk) => {
    try {
      const frames = decoder.push(chunk);
      for (const frame of frames) {
        const reply = await onMessage(frame);
        if (reply !== undefined) {
          outputStream.write(encodeNativeMessage(reply, options.maxBytes ?? MAX_NATIVE_MESSAGE_BYTES));
        }
      }
    } catch (err) {
      options.onError?.(err);
    }
  };
  inputStream.on('data', onData);
  return {
    detach() {
      inputStream.off('data', onData);
      decoder.reset();
    },
  };
}
