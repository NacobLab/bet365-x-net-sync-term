const fs = require("fs");
const crypto = require("crypto");

const input = fs.readFileSync(process.argv[2] || "string.txt", "utf-8").trim();
const raw = Buffer.from(input, "base64");

const KEY = Buffer.from([
  0x2d, 0x43, 0x59, 0x0c, 0x22, 0x38, 0x4e, 0x5a,
  0x7b, 0xea, 0x2d, 0x43, 0x59, 0x0c, 0x22, 0x38,
]);

function tryDecrypt(raw, r45Len) {
  const ivOff = 4 + r45Len;
  if (ivOff + 16 >= raw.length) return null;
  const iv = raw.slice(ivOff, ivOff + 16);
  const ct = raw.slice(ivOff + 16);
  const dec = crypto.createDecipheriv("aes-128-ctr", KEY, iv);
  return Buffer.concat([dec.update(ct), dec.final()]);
}

function parseTLV(buf) {
  const fields = [];
  let pos = 0;
  while (pos < buf.length - 2) {
    const kl = buf[pos++];
    if (kl === 0 || kl > 100 || pos + kl > buf.length) break;
    const k = buf.slice(pos, pos + kl);
    if (!k.every(b => b >= 0x20 && b < 0x7f)) break;
    pos += kl;
    if (pos + 2 > buf.length) break;
    const vl = buf[pos] | (buf[pos + 1] << 8);
    pos += 2;
    if (vl > buf.length - pos + 50) break;
    if (pos + vl > buf.length) break;
    fields.push({ key: k.toString("ascii"), val: buf.slice(pos, pos + vl), len: vl });
    pos += vl;
  }
  return fields;
}

function fmtVal(v) {
  if (v.every(b => b >= 0x20 && b < 0x7f)) return v.toString("ascii");
  if (v.length <= 8) return "0x" + v.toString("hex");
  const s = v.toString("latin1").replace(/[^\x20-\x7e]/g, c =>
    "\\x" + c.charCodeAt(0).toString(16).padStart(2, "0"));
  return s.length > 80 ? s.slice(0, 77) + "..." : s;
}

let pt, sstLen;
for (let n = 0; n <= Math.min(500, raw.length - 20); n++) {
  const dec = tryDecrypt(raw, n);
  if (!dec) continue;
  const f = parseTLV(dec);
  if (f.length >= 5) { pt = dec; sstLen = n; break; }
}

if (!pt) { console.error("decryption failed"); process.exit(1); }

const iv = raw.slice(4 + sstLen, 4 + sstLen + 16);
console.log("version: %d.%d  format: %d  sst: %d bytes  iv: %s",
  raw[0], raw[1], (raw[2] << 8) | raw[3], sstLen, iv.toString("hex"));
console.log("plaintext: %d bytes\n", pt.length);

const fields = parseTLV(pt);
for (const f of fields) {
  const v = fmtVal(f.val);
  const show = v.length > 100 ? v.slice(0, 97) + "..." : v;
  console.log("  %-4s (%3d)  %s", f.key, f.len, show);
}

const fld = fields.find(f => f.key === "f");
if (fld && fld.val.length > 3) {
  console.log("\n  -- nested f sub-fields --");
  for (const sf of parseTLV(fld.val)) {
    console.log("    %-6s (%3d)  %s", sf.key, sf.len, fmtVal(sf.val));
  }
}
