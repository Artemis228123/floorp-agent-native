/**
 * Exact Firefox / Floorp Native Messaging binary framing.
 * Format: 4-byte unsigned 32-bit little-endian byte length followed by UTF-8 JSON payload.
 * Hardened against framing DoS, frame drops, & deadlocks:
 *  - Consumes frame bytes BEFORE JSON.parse so corrupt JSON never wedges #buffer
 *  - Reports recoverable per-frame JSON parse errors via callback/pushWithErrors without losing
 *    valid frames before OR after the corrupt frame in the same coalesced chunk
 *  - Treats invalid frame lengths (0 or > maxBytes) as fatal framing errors
 *  - Dispatches decoded frames concurrently so coalesced agent.run + RPC reply never deadlock
 *  - Handles outputStream 'error' (EPIPE) cleanly without crashing Node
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

export class NativeMessageDecoder {
  #maxBytes;
  #buffer = Buffer.alloc(0);

  constructor(maxBytes = MAX_NATIVE_MESSAGE_BYTES) {
    this.#maxBytes = maxBytes;
  }

  get bufferedBytes() {
    return this.#buffer.length;
  }

  /**
   * Decode all complete frames from `chunk`.
   * Invalid frame lengths throw immediately (`err.fatalFraming = true`).
   * Corrupt JSON frames are reported to `onFrameError` (when supplied) so valid frames
   * earlier AND later in the same chunk are all delivered without stalls or loss.
   */
  push(chunk, onFrameError = null) {
    const incoming = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    this.#buffer = this.#buffer.length === 0 ? incoming : Buffer.concat([this.#buffer, incoming]);

    const messages = [];
    let firstParseErr = null;
    while (this.#buffer.length >= 4) {
      const msgLen = this.#buffer.readUInt32LE(0);
      if (msgLen === 0 || msgLen > this.#maxBytes) {
        this.#buffer = Buffer.alloc(0);
        const err = new RangeError(`Invalid Native Messaging frame length: ${msgLen} (max ${this.#maxBytes})`);
        err.fatalFraming = true;
        throw err;
      }
      if (this.#buffer.length < 4 + msgLen) {
        break;
      }
      // Consume frame bytes BEFORE JSON.parse so malformed JSON can NEVER wedge the decoder!
      const payloadBuf = Buffer.from(this.#buffer.subarray(4, 4 + msgLen));
      const remaining = this.#buffer.length - (4 + msgLen);
      this.#buffer = remaining > 0 ? Buffer.from(this.#buffer.subarray(4 + msgLen)) : Buffer.alloc(0);

      try {
        messages.push(JSON.parse(payloadBuf.toString('utf8')));
      } catch (parseErr) {
        parseErr.malformedJsonFrame = true;
        if (typeof onFrameError === 'function') {
          onFrameError(parseErr);
        } else if (!firstParseErr) {
          firstParseErr = parseErr;
        }
      }
    }
    if (firstParseErr && typeof onFrameError !== 'function') {
      firstParseErr.decodedMessages = messages;
      throw firstParseErr;
    }
    return messages;
  }

  reset() {
    this.#buffer = Buffer.alloc(0);
  }
}

export function attachNativeMessagingStreams(inputStream, outputStream, onMessage, options = {}) {
  const maxBytes = options.maxBytes ?? MAX_NATIVE_MESSAGE_BYTES;
  const decoder = new NativeMessageDecoder(maxBytes);
  let detached = false;

  const onOutputError = (err) => {
    options.onError?.(err);
  };
  outputStream.on('error', onOutputError);

  const onData = (chunk) => {
    if (detached) return;
    let frames;
    try {
      frames = decoder.push(chunk, (frameErr) => options.onError?.(frameErr));
    } catch (err) {
      options.onError?.(err);
      if (err?.fatalFraming) {
        detached = true;
        inputStream.off('data', onData);
      }
      return;
    }

    // Dispatch each decoded frame independently so long-running browser-initiated
    // calls (like agent.run) never block RPC responses coalesced in the same chunk.
    for (const frame of frames) {
      Promise.resolve()
        .then(() => onMessage(frame))
        .then((reply) => {
          if (detached || reply === undefined || outputStream.destroyed || outputStream.writableEnded) return;
          outputStream.write(encodeNativeMessage(reply, maxBytes));
        })
        .catch((err) => options.onError?.(err));
    }
  };

  inputStream.on('data', onData);
  return {
    detach() {
      detached = true;
      inputStream.off('data', onData);
      outputStream.off('error', onOutputError);
      decoder.reset();
    },
  };
}
