using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Text;

namespace SingBoxMerger
{
    /// <summary>
    /// 与官方 SagerNet sing-box (SFA / SFI) 100% 字节级兼容的 QRS (QR Stream) 与 .bpf (ProfileContent) 编码器
    /// 参考：SagerNet/sing-box experimental/libbox/profile_import.go & SagerNet/sing-box-for-android qrs/
    /// </summary>
    public static class QrsEncoder
    {
        public const string OfficialUrlPrefix = "https://qrss.netlify.app/#";
        public const int DefaultFps = 10;
        public const int DefaultSliceSize = 500;
        public const double RecoveryFactor = 1.6;

        public class QrsFrame
        {
            public string Content { get; set; }
            public int FrameIndex { get; set; }
            public int TotalBlocks { get; set; }
        }

        /// <summary>
        /// 按官方 libbox/profile_import.go 规范生成本地 .bpf (ProfileContent) 二进制包
        /// 手机扫码解码后直接成为本地配置，无需局域网或互联网！
        /// </summary>
        public static byte[] EncodeBpfProfile(string profileName, string configJson)
        {
            using (var outer = new MemoryStream())
            {
                outer.WriteByte(3); // MessageTypeProfileContent = 3
                outer.WriteByte(1); // version = 1

                using (var gzip = new GZipStream(outer, CompressionMode.Compress, true))
                using (var inner = new MemoryStream())
                {
                    WriteVarbinString(inner, profileName ?? "sing-box");
                    WriteInt32BE(inner, 0); // ProfileTypeLocal = 0
                    WriteVarbinString(inner, configJson ?? "{}");

                    byte[] innerBytes = inner.ToArray();
                    gzip.Write(innerBytes, 0, innerBytes.Length);
                }

                return outer.ToArray();
            }
        }

        /// <summary>
        /// 按官方 QRSEncoder.appendFileHeaderMeta 添加文件头元数据
        /// </summary>
        public static byte[] AppendFileHeaderMeta(byte[] data, string filename, string contentType)
        {
            string meta = string.Format("{{\"filename\":\"{0}\",\"contentType\":\"{1}\"}}",
                EscapeJsonString(filename ?? "profile.bpf"),
                EscapeJsonString(contentType ?? "application/octet-stream"));
            byte[] metaBytes = Encoding.UTF8.GetBytes(meta);

            byte[] result = new byte[4 + metaBytes.Length + 4 + data.Length];
            int offset = 0;
            WriteInt32BE(result, offset, metaBytes.Length);
            offset += 4;
            Buffer.BlockCopy(metaBytes, 0, result, offset, metaBytes.Length);
            offset += metaBytes.Length;
            WriteInt32BE(result, offset, data.Length);
            offset += 4;
            Buffer.BlockCopy(data, 0, result, offset, data.Length);
            return result;
        }

        /// <summary>
        /// 生成官方兼容的 QRS 动态二维码帧序列（Luby Transform 喷泉码 + RFC 1950 Zlib + 官方 CRC32 校验）
        /// </summary>
        public static List<QrsFrame> EncodeProfileToQrsFrames(string profileName, string configJson, int sliceSize, out int totalBlocks, out int compressedBytes)
        {
            if (sliceSize < 100) sliceSize = 100;
            if (sliceSize > 2000) sliceSize = 2000; // 对齐官方 QR Version 40 (2,953 bytes) 容量上限
            string safeProfileName = string.IsNullOrWhiteSpace(profileName) ? "sing-box" : profileName.Trim();

            byte[] bpf = EncodeBpfProfile(safeProfileName, configJson);
            byte[] dataWithMeta = AppendFileHeaderMeta(bpf, safeProfileName + ".bpf", "application/octet-stream");
            byte[] compressed = ZlibCompress(dataWithMeta);
            compressedBytes = compressed.Length;

            int k = (compressed.Length + sliceSize - 1) / sliceSize;
            if (k <= 0) k = 1;
            totalBlocks = k;

            byte[] padded = new byte[k * sliceSize];
            Buffer.BlockCopy(compressed, 0, padded, 0, compressed.Length);

            var blocks = new List<byte[]>(k);
            for (int i = 0; i < k; i++)
            {
                byte[] blk = new byte[sliceSize];
                Buffer.BlockCopy(padded, i * sliceSize, blk, 0, sliceSize);
                blocks.Add(blk);
            }

            // 官方校验和：CRC32(originalData) ^ k
            uint crc = ComputeCrc32(dataWithMeta);
            uint checksum = crc ^ (uint)k;

            int frameCount = Math.Max((int)Math.Ceiling(k * RecoveryFactor), k + 8);
            var frames = new List<QrsFrame>(frameCount);

            // 前 k 帧优先包含单块（degree=1）确保扫描一遍即可快速还原，后续帧用 Ideal Soliton 喷泉码补齐丢帧
            for (int fIdx = 0; fIdx < frameCount; fIdx++)
            {
                int degree;
                int[] indices;
                if (fIdx < k)
                {
                    degree = 1;
                    indices = new[] { fIdx };
                }
                else
                {
                    var rng = new Random(fIdx * 7919 + 17);
                    // 限制单帧 degree 上限，确保 Base64 + URL 前缀永远 <= 2,953 字节（QR Version 40 容量内）
                    int maxDegree = Math.Max(1, Math.Min(k, (2160 - 16 - sliceSize) / 4));
                    degree = Math.Min(SampleSoliton(k, rng), maxDegree);
                    indices = SelectIndices(k, degree, rng);
                }

                byte[] blockData = XorBlocks(blocks, indices);
                byte[] payload = BuildPayload(degree, indices, k, compressed.Length, checksum, blockData);
                string b64 = Convert.ToBase64String(payload);

                frames.Add(new QrsFrame
                {
                    Content = OfficialUrlPrefix + b64,
                    FrameIndex = fIdx,
                    TotalBlocks = k
                });
            }

            return frames;
        }

        private sealed class QrsDecodedFrame
        {
            public int[] Indices;
            public byte[] Data;
        }

        /// <summary>
        /// 自测用：使用真实 LT 喷泉码剥离解码器 (peeling / belief propagation) 反向还原帧序列并校验 CRC32 + Adler-32，
        /// 既支持系统帧 (degree == 1)，也支持丢帧后由 XOR 冗余帧 (degree >= 2) 恢复。
        /// </summary>
        public static string VerifyDecodeFrames(List<QrsFrame> frames, out string decodedProfileName)
        {
            decodedProfileName = "";
            int k = 0, compressedSize = 0;
            uint expectedChecksum = 0;
            byte[][] recovered = null;
            var pending = new List<QrsDecodedFrame>();

            foreach (var frame in frames)
            {
                string b64 = frame.Content.StartsWith(OfficialUrlPrefix)
                    ? frame.Content.Substring(OfficialUrlPrefix.Length)
                    : frame.Content;
                byte[] payload = Convert.FromBase64String(b64);
                int off = 0;
                int degree = ReadInt32LE(payload, off); off += 4;
                int[] indices = new int[degree];
                for (int i = 0; i < degree; i++) { indices[i] = ReadInt32LE(payload, off); off += 4; }
                k = ReadInt32LE(payload, off); off += 4;
                compressedSize = ReadInt32LE(payload, off); off += 4;
                expectedChecksum = (uint)ReadInt32LE(payload, off); off += 4;

                if (recovered == null) recovered = new byte[k][];
                byte[] data = new byte[payload.Length - off];
                Buffer.BlockCopy(payload, off, data, 0, data.Length);
                pending.Add(new QrsDecodedFrame { Indices = indices, Data = data });
            }

            if (recovered == null)
                throw new InvalidOperationException("QRS 帧列表为空");

            // LT 剥离解码（迭代消除已恢复块，直到没有新块可解）
            bool progress = true;
            while (progress)
            {
                progress = false;
                for (int f = pending.Count - 1; f >= 0; f--)
                {
                    var pf = pending[f];
                    var remaining = new List<int>(pf.Indices.Length);
                    for (int i = 0; i < pf.Indices.Length; i++)
                    {
                        int idx = pf.Indices[i];
                        if (recovered[idx] != null)
                        {
                            byte[] known = recovered[idx];
                            int len = Math.Min(pf.Data.Length, known.Length);
                            for (int b = 0; b < len; b++) pf.Data[b] ^= known[b];
                        }
                        else
                        {
                            remaining.Add(idx);
                        }
                    }
                    if (remaining.Count == 0)
                    {
                        pending.RemoveAt(f);
                    }
                    else if (remaining.Count == 1)
                    {
                        recovered[remaining[0]] = pf.Data;
                        pending.RemoveAt(f);
                        progress = true;
                    }
                    else
                    {
                        pf.Indices = remaining.ToArray();
                    }
                }
            }

            if (recovered.Any(b => b == null))
                throw new InvalidOperationException("QRS 解码未集齐全部数据块");

            using (var ms = new MemoryStream())
            {
                foreach (var b in recovered) ms.Write(b, 0, b.Length);
                byte[] compressed = new byte[compressedSize];
                Buffer.BlockCopy(ms.ToArray(), 0, compressed, 0, compressedSize);
                byte[] dataWithMeta = ZlibDecompress(compressed);

                uint computed = ComputeCrc32(dataWithMeta) ^ (uint)k;
                if (computed != expectedChecksum)
                    throw new InvalidOperationException("QRS CRC32 校验和不匹配");

                int metaLen = ReadInt32BE(dataWithMeta, 0);
                int dataLen = ReadInt32BE(dataWithMeta, 4 + metaLen);
                byte[] bpf = new byte[dataLen];
                Buffer.BlockCopy(dataWithMeta, 4 + metaLen + 4, bpf, 0, dataLen);

                // 解码 .bpf (ProfileContent)
                if (bpf[0] != 3 || bpf[1] != 1)
                    throw new InvalidOperationException(".bpf 头版本无效");

                using (var gzIn = new MemoryStream(bpf, 2, bpf.Length - 2))
                using (var gz = new GZipStream(gzIn, CompressionMode.Decompress))
                using (var raw = new MemoryStream())
                {
                    gz.CopyTo(raw);
                    raw.Position = 0;
                    decodedProfileName = ReadVarbinString(raw);
                    int pType = ReadInt32BE(raw);
                    if (pType != 0) throw new InvalidOperationException(".bpf 类型非 Local");
                    return ReadVarbinString(raw);
                }
            }
        }

        private static byte[] BuildPayload(int degree, int[] indices, int k, int compressedSize, uint checksum, byte[] data)
        {
            int headerSize = 4 + 4 * indices.Length + 4 + 4 + 4;
            byte[] payload = new byte[headerSize + data.Length];
            int off = 0;
            WriteInt32LE(payload, off, degree); off += 4;
            foreach (int idx in indices) { WriteInt32LE(payload, off, idx); off += 4; }
            WriteInt32LE(payload, off, k); off += 4;
            WriteInt32LE(payload, off, compressedSize); off += 4;
            WriteInt32LE(payload, off, (int)checksum); off += 4;
            Buffer.BlockCopy(data, 0, payload, off, data.Length);
            return payload;
        }

        private static int SampleSoliton(int k, Random rng)
        {
            if (k <= 1) return 1;
            double p = rng.NextDouble();
            double cdf = 1.0 / k;
            if (p < cdf) return 1;
            for (int d = 2; d <= k; d++)
            {
                cdf += 1.0 / ((double)d * (d - 1));
                if (p < cdf) return d;
            }
            return k;
        }

        private static int[] SelectIndices(int k, int degree, Random rng)
        {
            int take = Math.Min(degree, k);
            var pool = Enumerable.Range(0, k).ToArray();
            for (int i = 0; i < take; i++)
            {
                int j = rng.Next(i, k);
                int tmp = pool[i]; pool[i] = pool[j]; pool[j] = tmp;
            }
            int[] res = new int[take];
            Array.Copy(pool, 0, res, 0, take);
            return res;
        }

        private static byte[] XorBlocks(List<byte[]> blocks, int[] indices)
        {
            byte[] res = (byte[])blocks[indices[0]].Clone();
            for (int i = 1; i < indices.Length; i++)
            {
                byte[] src = blocks[indices[i]];
                for (int b = 0; b < res.Length; b++) res[b] ^= src[b];
            }
            return res;
        }

        private static byte[] ZlibCompress(byte[] data)
        {
            using (var ms = new MemoryStream())
            {
                ms.WriteByte(0x78);
                ms.WriteByte(0x9C);
                using (var ds = new DeflateStream(ms, CompressionMode.Compress, true))
                {
                    ds.Write(data, 0, data.Length);
                }
                uint adler = ComputeAdler32(data);
                WriteInt32BE(ms, (int)adler);
                return ms.ToArray();
            }
        }

        private static byte[] ZlibDecompress(byte[] zlibData)
        {
            if (zlibData == null || zlibData.Length < 6)
                throw new InvalidDataException("Invalid zlib stream.");
            using (var input = new MemoryStream(zlibData, 2, zlibData.Length - 6))
            using (var ds = new DeflateStream(input, CompressionMode.Decompress))
            using (var output = new MemoryStream())
            {
                ds.CopyTo(output);
                byte[] decoded = output.ToArray();
                uint expectedAdler = (uint)ReadInt32BE(zlibData, zlibData.Length - 4);
                uint actualAdler = ComputeAdler32(decoded);
                if (expectedAdler != actualAdler)
                    throw new InvalidDataException("Invalid zlib Adler-32 checksum.");
                return decoded;
            }
        }

        private static string EscapeJsonString(string s)
        {
            var sb = new StringBuilder(s.Length);
            foreach (char c in s)
            {
                switch (c)
                {
                    case '"': sb.Append("\\\""); break;
                    case '\\': sb.Append("\\\\"); break;
                    case '\b': sb.Append("\\b"); break;
                    case '\f': sb.Append("\\f"); break;
                    case '\n': sb.Append("\\n"); break;
                    case '\r': sb.Append("\\r"); break;
                    case '\t': sb.Append("\\t"); break;
                    default:
                        if (c < 0x20) sb.AppendFormat("\\u{0:x4}", (int)c);
                        else sb.Append(c);
                        break;
                }
            }
            return sb.ToString();
        }

        private static uint ComputeAdler32(byte[] data)
        {
            uint a = 1, b = 0;
            const uint mod = 65521;
            foreach (byte x in data)
            {
                a = (a + x) % mod;
                b = (b + a) % mod;
            }
            return (b << 16) | a;
        }

        private static readonly uint[] Crc32Table = BuildCrc32Table();

        private static uint[] BuildCrc32Table()
        {
            var t = new uint[256];
            for (uint i = 0; i < 256; i++)
            {
                uint c = i;
                for (int j = 0; j < 8; j++)
                    c = (c & 1) != 0 ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
                t[i] = c;
            }
            return t;
        }

        private static uint ComputeCrc32(byte[] data)
        {
            uint crc = 0xFFFFFFFFu;
            foreach (byte b in data)
                crc = Crc32Table[(crc ^ b) & 0xFF] ^ (crc >> 8);
            return crc ^ 0xFFFFFFFFu;
        }

        private static void WriteVarbinString(Stream s, string value)
        {
            byte[] bytes = Encoding.UTF8.GetBytes(value ?? "");
            WriteUvarint(s, (ulong)bytes.Length);
            s.Write(bytes, 0, bytes.Length);
        }

        private static string ReadVarbinString(Stream s)
        {
            ulong len = ReadUvarint(s);
            byte[] buf = new byte[len];
            int read = 0;
            while (read < buf.Length)
            {
                int n = s.Read(buf, read, buf.Length - read);
                if (n <= 0) throw new EndOfStreamException();
                read += n;
            }
            return Encoding.UTF8.GetString(buf);
        }

        private static void WriteUvarint(Stream s, ulong x)
        {
            while (x >= 0x80)
            {
                s.WriteByte((byte)(x | 0x80));
                x >>= 7;
            }
            s.WriteByte((byte)x);
        }

        private static ulong ReadUvarint(Stream s)
        {
            ulong x = 0;
            int shift = 0;
            while (true)
            {
                int b = s.ReadByte();
                if (b < 0) throw new EndOfStreamException();
                if (b < 0x80) return x | ((ulong)b << shift);
                x |= ((ulong)(b & 0x7F)) << shift;
                shift += 7;
            }
        }

        private static void WriteInt32BE(Stream s, int v)
        {
            s.WriteByte((byte)(v >> 24));
            s.WriteByte((byte)(v >> 16));
            s.WriteByte((byte)(v >> 8));
            s.WriteByte((byte)v);
        }

        private static int ReadInt32BE(Stream s)
        {
            int b0 = s.ReadByte(), b1 = s.ReadByte(), b2 = s.ReadByte(), b3 = s.ReadByte();
            if ((b0 | b1 | b2 | b3) < 0) throw new EndOfStreamException();
            return (b0 << 24) | (b1 << 16) | (b2 << 8) | b3;
        }

        private static void WriteInt32BE(byte[] buf, int off, int v)
        {
            buf[off] = (byte)(v >> 24);
            buf[off + 1] = (byte)(v >> 16);
            buf[off + 2] = (byte)(v >> 8);
            buf[off + 3] = (byte)v;
        }

        private static int ReadInt32BE(byte[] buf, int off)
        {
            return (buf[off] << 24) | (buf[off + 1] << 16) | (buf[off + 2] << 8) | buf[off + 3];
        }

        private static void WriteInt32LE(byte[] buf, int off, int v)
        {
            buf[off] = (byte)v;
            buf[off + 1] = (byte)(v >> 8);
            buf[off + 2] = (byte)(v >> 16);
            buf[off + 3] = (byte)(v >> 24);
        }

        private static int ReadInt32LE(byte[] buf, int off)
        {
            return buf[off] | (buf[off + 1] << 8) | (buf[off + 2] << 16) | (buf[off + 3] << 24);
        }
    }
}
