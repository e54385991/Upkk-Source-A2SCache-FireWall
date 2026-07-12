function bytesFromHex(hex) {
  return String(hex || "").match(/[0-9a-fA-F]{2}/g)?.map((value) => Number.parseInt(value, 16)) || [];
}

export function formatL4(entry, mode) {
  const hex = String(entry?.packet_hex || entry?.data_hex || entry?.hex || "").trim().toLowerCase();
  if (mode !== "string") return hex;
  return bytesFromHex(hex).map((byte) => byte >= 0x20 && byte <= 0x7e
    ? String.fromCharCode(byte)
    : `\\x${byte.toString(16).padStart(2, "0")}`).join("");
}

export function lengthLabel(entry) {
  const frame = Number(entry?.packet_len || entry?.length || 0);
  const l4 = Number(entry?.l4_len || 0);
  const payload = Number(entry?.payload_len || 0);
  return `${frame} / ${l4} / ${payload}${entry?.truncated ? " *" : ""}`;
}
