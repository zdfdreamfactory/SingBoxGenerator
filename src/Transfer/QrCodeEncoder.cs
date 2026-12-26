using System;
using System.Collections.Generic;
using System.Text;
using System.Windows;
using System.Windows.Media;
using System.Windows.Media.Imaging;

namespace SingBoxMerger
{
    /// <summary>
    /// 零依赖纯 C# ISO/IEC 18004 QR Code 编码器（支持 Version 1–40，Byte 模式，纠错等级 L，最多 2,953 字节）
    /// </summary>
    public static class QrCodeEncoder
    {
        private struct VersionSpec
        {
            public int Version;
            public int TotalDataCodewords;
            public int EcCodewordsPerBlock;
            public int Group1Blocks;
            public int Group1DataCodewords;
            public int Group2Blocks;
            public int Group2DataCodewords;
            public int[] Alignment;
        }

        // ISO/IEC 18004 Table 9 (ECC Level L) & Annex E (Versions 1–40)
        private static readonly VersionSpec[] Specs = new[]
        {
            new VersionSpec { Version = 1,  TotalDataCodewords = 19,  EcCodewordsPerBlock = 7,  Group1Blocks = 1, Group1DataCodewords = 19,  Group2Blocks = 0, Group2DataCodewords = 0,   Alignment = new int[0] },
            new VersionSpec { Version = 2,  TotalDataCodewords = 34,  EcCodewordsPerBlock = 10, Group1Blocks = 1, Group1DataCodewords = 34,  Group2Blocks = 0, Group2DataCodewords = 0,   Alignment = new[] { 6, 18 } },
            new VersionSpec { Version = 3,  TotalDataCodewords = 55,  EcCodewordsPerBlock = 15, Group1Blocks = 1, Group1DataCodewords = 55,  Group2Blocks = 0, Group2DataCodewords = 0,   Alignment = new[] { 6, 22 } },
            new VersionSpec { Version = 4,  TotalDataCodewords = 80,  EcCodewordsPerBlock = 20, Group1Blocks = 1, Group1DataCodewords = 80,  Group2Blocks = 0, Group2DataCodewords = 0,   Alignment = new[] { 6, 26 } },
            new VersionSpec { Version = 5,  TotalDataCodewords = 108, EcCodewordsPerBlock = 26, Group1Blocks = 1, Group1DataCodewords = 108, Group2Blocks = 0, Group2DataCodewords = 0,   Alignment = new[] { 6, 30 } },
            new VersionSpec { Version = 6,  TotalDataCodewords = 136, EcCodewordsPerBlock = 18, Group1Blocks = 2, Group1DataCodewords = 68,  Group2Blocks = 0, Group2DataCodewords = 0,   Alignment = new[] { 6, 34 } },
            new VersionSpec { Version = 7,  TotalDataCodewords = 156, EcCodewordsPerBlock = 20, Group1Blocks = 2, Group1DataCodewords = 78,  Group2Blocks = 0, Group2DataCodewords = 0,   Alignment = new[] { 6, 22, 38 } },
            new VersionSpec { Version = 8,  TotalDataCodewords = 194, EcCodewordsPerBlock = 24, Group1Blocks = 2, Group1DataCodewords = 97,  Group2Blocks = 0, Group2DataCodewords = 0,   Alignment = new[] { 6, 24, 42 } },
            new VersionSpec { Version = 9,  TotalDataCodewords = 232, EcCodewordsPerBlock = 30, Group1Blocks = 2, Group1DataCodewords = 116, Group2Blocks = 0, Group2DataCodewords = 0,   Alignment = new[] { 6, 26, 46 } },
            new VersionSpec { Version = 10, TotalDataCodewords = 274, EcCodewordsPerBlock = 18, Group1Blocks = 2, Group1DataCodewords = 68,  Group2Blocks = 2, Group2DataCodewords = 69,  Alignment = new[] { 6, 28, 50 } },
            new VersionSpec { Version = 11, TotalDataCodewords = 324, EcCodewordsPerBlock = 20, Group1Blocks = 4, Group1DataCodewords = 81,  Group2Blocks = 0, Group2DataCodewords = 0,   Alignment = new[] { 6, 30, 54 } },
            new VersionSpec { Version = 12, TotalDataCodewords = 370, EcCodewordsPerBlock = 24, Group1Blocks = 2, Group1DataCodewords = 92,  Group2Blocks = 2, Group2DataCodewords = 93,  Alignment = new[] { 6, 32, 58 } },
            new VersionSpec { Version = 13, TotalDataCodewords = 428, EcCodewordsPerBlock = 26, Group1Blocks = 4, Group1DataCodewords = 107, Group2Blocks = 0, Group2DataCodewords = 0,   Alignment = new[] { 6, 34, 62 } },
            new VersionSpec { Version = 14, TotalDataCodewords = 461, EcCodewordsPerBlock = 30, Group1Blocks = 3, Group1DataCodewords = 115, Group2Blocks = 1, Group2DataCodewords = 116, Alignment = new[] { 6, 26, 46, 66 } },
            new VersionSpec { Version = 15, TotalDataCodewords = 523, EcCodewordsPerBlock = 22, Group1Blocks = 5, Group1DataCodewords = 87,  Group2Blocks = 1, Group2DataCodewords = 88,  Alignment = new[] { 6, 26, 48, 70 } },
            new VersionSpec { Version = 16, TotalDataCodewords = 589, EcCodewordsPerBlock = 24, Group1Blocks = 5, Group1DataCodewords = 98,  Group2Blocks = 1, Group2DataCodewords = 99,  Alignment = new[] { 6, 26, 50, 74 } },
            new VersionSpec { Version = 17, TotalDataCodewords = 647, EcCodewordsPerBlock = 28, Group1Blocks = 1, Group1DataCodewords = 107, Group2Blocks = 5, Group2DataCodewords = 108, Alignment = new[] { 6, 30, 54, 78 } },
            new VersionSpec { Version = 18, TotalDataCodewords = 721, EcCodewordsPerBlock = 30, Group1Blocks = 5, Group1DataCodewords = 120, Group2Blocks = 1, Group2DataCodewords = 121, Alignment = new[] { 6, 30, 56, 82 } },
            new VersionSpec { Version = 19, TotalDataCodewords = 795, EcCodewordsPerBlock = 28, Group1Blocks = 3, Group1DataCodewords = 113, Group2Blocks = 4, Group2DataCodewords = 114, Alignment = new[] { 6, 30, 58, 86 } },
            new VersionSpec { Version = 20, TotalDataCodewords = 861,  EcCodewordsPerBlock = 28, Group1Blocks = 3,  Group1DataCodewords = 107, Group2Blocks = 5,  Group2DataCodewords = 108, Alignment = new[] { 6, 34, 62, 90 } },
            new VersionSpec { Version = 21, TotalDataCodewords = 932,  EcCodewordsPerBlock = 28, Group1Blocks = 4,  Group1DataCodewords = 116, Group2Blocks = 4,  Group2DataCodewords = 117, Alignment = new[] { 6, 28, 50, 72, 94 } },
            new VersionSpec { Version = 22, TotalDataCodewords = 1006, EcCodewordsPerBlock = 28, Group1Blocks = 2,  Group1DataCodewords = 111, Group2Blocks = 7,  Group2DataCodewords = 112, Alignment = new[] { 6, 26, 50, 74, 98 } },
            new VersionSpec { Version = 23, TotalDataCodewords = 1094, EcCodewordsPerBlock = 30, Group1Blocks = 4,  Group1DataCodewords = 121, Group2Blocks = 5,  Group2DataCodewords = 122, Alignment = new[] { 6, 30, 54, 78, 102 } },
            new VersionSpec { Version = 24, TotalDataCodewords = 1174, EcCodewordsPerBlock = 30, Group1Blocks = 6,  Group1DataCodewords = 117, Group2Blocks = 4,  Group2DataCodewords = 118, Alignment = new[] { 6, 28, 54, 80, 106 } },
            new VersionSpec { Version = 25, TotalDataCodewords = 1276, EcCodewordsPerBlock = 26, Group1Blocks = 8,  Group1DataCodewords = 106, Group2Blocks = 4,  Group2DataCodewords = 107, Alignment = new[] { 6, 32, 58, 84, 110 } },
            new VersionSpec { Version = 26, TotalDataCodewords = 1370, EcCodewordsPerBlock = 28, Group1Blocks = 10, Group1DataCodewords = 114, Group2Blocks = 2,  Group2DataCodewords = 115, Alignment = new[] { 6, 30, 58, 86, 114 } },
            new VersionSpec { Version = 27, TotalDataCodewords = 1468, EcCodewordsPerBlock = 30, Group1Blocks = 8,  Group1DataCodewords = 122, Group2Blocks = 4,  Group2DataCodewords = 123, Alignment = new[] { 6, 34, 62, 90, 118 } },
            new VersionSpec { Version = 28, TotalDataCodewords = 1531, EcCodewordsPerBlock = 30, Group1Blocks = 3,  Group1DataCodewords = 117, Group2Blocks = 10, Group2DataCodewords = 118, Alignment = new[] { 6, 26, 50, 74, 98, 122 } },
            new VersionSpec { Version = 29, TotalDataCodewords = 1631, EcCodewordsPerBlock = 30, Group1Blocks = 7,  Group1DataCodewords = 116, Group2Blocks = 7,  Group2DataCodewords = 117, Alignment = new[] { 6, 30, 54, 78, 102, 126 } },
            new VersionSpec { Version = 30, TotalDataCodewords = 1735, EcCodewordsPerBlock = 30, Group1Blocks = 5,  Group1DataCodewords = 115, Group2Blocks = 10, Group2DataCodewords = 116, Alignment = new[] { 6, 26, 52, 78, 104, 130 } },
            new VersionSpec { Version = 31, TotalDataCodewords = 1843, EcCodewordsPerBlock = 30, Group1Blocks = 13, Group1DataCodewords = 115, Group2Blocks = 3,  Group2DataCodewords = 116, Alignment = new[] { 6, 30, 56, 82, 108, 134 } },
            new VersionSpec { Version = 32, TotalDataCodewords = 1955, EcCodewordsPerBlock = 30, Group1Blocks = 17, Group1DataCodewords = 115, Group2Blocks = 0,  Group2DataCodewords = 0,   Alignment = new[] { 6, 34, 60, 86, 112, 138 } },
            new VersionSpec { Version = 33, TotalDataCodewords = 2071, EcCodewordsPerBlock = 30, Group1Blocks = 17, Group1DataCodewords = 115, Group2Blocks = 1,  Group2DataCodewords = 116, Alignment = new[] { 6, 30, 58, 86, 114, 142 } },
            new VersionSpec { Version = 34, TotalDataCodewords = 2191, EcCodewordsPerBlock = 30, Group1Blocks = 13, Group1DataCodewords = 115, Group2Blocks = 6,  Group2DataCodewords = 116, Alignment = new[] { 6, 34, 62, 90, 118, 146 } },
            new VersionSpec { Version = 35, TotalDataCodewords = 2306, EcCodewordsPerBlock = 30, Group1Blocks = 12, Group1DataCodewords = 121, Group2Blocks = 7,  Group2DataCodewords = 122, Alignment = new[] { 6, 30, 54, 78, 102, 126, 150 } },
            new VersionSpec { Version = 36, TotalDataCodewords = 2434, EcCodewordsPerBlock = 30, Group1Blocks = 6,  Group1DataCodewords = 121, Group2Blocks = 14, Group2DataCodewords = 122, Alignment = new[] { 6, 24, 50, 76, 102, 128, 154 } },
            new VersionSpec { Version = 37, TotalDataCodewords = 2566, EcCodewordsPerBlock = 30, Group1Blocks = 17, Group1DataCodewords = 122, Group2Blocks = 4,  Group2DataCodewords = 123, Alignment = new[] { 6, 28, 54, 80, 106, 132, 158 } },
            new VersionSpec { Version = 38, TotalDataCodewords = 2702, EcCodewordsPerBlock = 30, Group1Blocks = 4,  Group1DataCodewords = 122, Group2Blocks = 18, Group2DataCodewords = 123, Alignment = new[] { 6, 32, 58, 84, 110, 136, 162 } },
            new VersionSpec { Version = 39, TotalDataCodewords = 2812, EcCodewordsPerBlock = 30, Group1Blocks = 20, Group1DataCodewords = 117, Group2Blocks = 4,  Group2DataCodewords = 118, Alignment = new[] { 6, 26, 54, 82, 110, 138, 166 } },
            new VersionSpec { Version = 40, TotalDataCodewords = 2956, EcCodewordsPerBlock = 30, Group1Blocks = 19, Group1DataCodewords = 118, Group2Blocks = 6,  Group2DataCodewords = 119, Alignment = new[] { 6, 30, 58, 86, 114, 142, 170 } }
        };

        public static bool[,] Encode(string text)
        {
            byte[] data = Encoding.UTF8.GetBytes(text ?? "");
            VersionSpec spec = SelectVersion(data.Length);

            var bits = new List<bool>(spec.TotalDataCodewords * 8);
            AppendBits(bits, 0x4, 4); // Byte mode
            int countBits = spec.Version <= 9 ? 8 : 16;
            AppendBits(bits, data.Length, countBits);
            foreach (byte b in data) AppendBits(bits, b, 8);

            int totalDataBits = spec.TotalDataCodewords * 8;
            int termBits = Math.Min(4, totalDataBits - bits.Count);
            AppendBits(bits, 0, termBits);
            while (bits.Count % 8 != 0) bits.Add(false);

            byte[] padBytes = new byte[] { 0xEC, 0x11 };
            int padIdx = 0;
            while (bits.Count < totalDataBits)
            {
                AppendBits(bits, padBytes[padIdx % 2], 8);
                padIdx++;
            }

            byte[] dataCodewords = new byte[spec.TotalDataCodewords];
            for (int i = 0; i < dataCodewords.Length; i++)
            {
                int val = 0;
                for (int b = 0; b < 8; b++)
                    val = (val << 1) | (bits[i * 8 + b] ? 1 : 0);
                dataCodewords[i] = (byte)val;
            }

            byte[] finalCodewords = BuildInterleavedCodewords(dataCodewords, spec);

            int size = spec.Version * 4 + 17;
            bool[,] bestMatrix = null;
            int bestPenalty = int.MaxValue;

            // 为加速高帧率 QRS 渲染，对常用掩码 0..7 择优
            for (int mask = 0; mask < 8; mask++)
            {
                bool[,] modules = new bool[size, size];
                bool[,] isFunc = new bool[size, size];

                DrawFunctionPatterns(modules, isFunc, spec);
                DrawCodewords(modules, isFunc, finalCodewords, size);
                ApplyMask(modules, isFunc, mask, size);
                DrawFormatBits(modules, isFunc, mask, size);
                if (spec.Version >= 7) DrawVersionBits(modules, isFunc, spec.Version, size);

                int penalty = CalculatePenalty(modules, size);
                if (penalty < bestPenalty)
                {
                    bestPenalty = penalty;
                    bestMatrix = modules;
                }
            }

            return bestMatrix;
        }

        public static BitmapSource RenderToBitmap(string text, int pixelPerModule = 5, int quietZone = 4)
        {
            bool[,] matrix = Encode(text);
            int size = matrix.GetLength(0);
            int totalModules = size + quietZone * 2;
            int imgSize = totalModules * pixelPerModule;

            var wb = new WriteableBitmap(imgSize, imgSize, 96, 96, PixelFormats.Bgr32, null);
            byte[] pixels = new byte[imgSize * imgSize * 4];
            for (int i = 0; i < pixels.Length; i++) pixels[i] = 255;

            for (int y = 0; y < size; y++)
            {
                for (int x = 0; x < size; x++)
                {
                    if (!matrix[y, x]) continue;
                    int pxStart = (x + quietZone) * pixelPerModule;
                    int pyStart = (y + quietZone) * pixelPerModule;
                    for (int dy = 0; dy < pixelPerModule; dy++)
                    {
                        int rowOffset = (pyStart + dy) * imgSize * 4;
                        for (int dx = 0; dx < pixelPerModule; dx++)
                        {
                            int idx = rowOffset + (pxStart + dx) * 4;
                            pixels[idx] = 0;
                            pixels[idx + 1] = 0;
                            pixels[idx + 2] = 0;
                            pixels[idx + 3] = 255;
                        }
                    }
                }
            }

            wb.WritePixels(new Int32Rect(0, 0, imgSize, imgSize), pixels, imgSize * 4, 0);
            wb.Freeze();
            return wb;
        }

        public static int GetCapacityBytes(int version)
        {
            int v = Math.Max(1, Math.Min(Specs.Length, version));
            VersionSpec s = Specs[v - 1];
            int headerBits = 4 + (s.Version <= 9 ? 8 : 16);
            return (s.TotalDataCodewords * 8 - headerBits) / 8;
        }

        public static int GetRecommendedQrsSliceSize(int displayPx, out int targetVersion)
        {
            int maxModules = Math.Max(21, (int)(displayPx / 3.3) - 8);
            targetVersion = Math.Max(6, Math.Min(40, (maxModules - 17) / 4));
            int capBytes = GetCapacityBytes(targetVersion);
            int maxPayload = ((capBytes - QrsEncoder.OfficialUrlPrefix.Length) / 4) * 3;
            int rawSlice = maxPayload - 44; // 预留 16B 帧头 + 约 7 个喷泉码索引字节
            int rounded = (rawSlice / 50) * 50;
            if (rounded < 150) return 150;
            if (rounded > 1500) return 1500;
            return rounded;
        }

        private static VersionSpec SelectVersion(int byteLen)
        {
            foreach (var s in Specs)
            {
                int headerBits = 4 + (s.Version <= 9 ? 8 : 16);
                int capacityBytes = (s.TotalDataCodewords * 8 - headerBits) / 8;
                if (byteLen <= capacityBytes) return s;
            }
            throw new InvalidOperationException("单帧二维码数据过长（超过 2,953 字节），请调小 QRS 分块大小。");
        }

        private static void AppendBits(List<bool> bits, int val, int len)
        {
            for (int i = len - 1; i >= 0; i--)
                bits.Add(((val >> i) & 1) != 0);
        }

        private static byte[] BuildInterleavedCodewords(byte[] data, VersionSpec spec)
        {
            var dataBlocks = new List<byte[]>();
            var ecBlocks = new List<byte[]>();
            byte[] divisor = ComputeRsDivisor(spec.EcCodewordsPerBlock);

            int offset = 0;
            for (int i = 0; i < spec.Group1Blocks; i++)
            {
                byte[] blk = new byte[spec.Group1DataCodewords];
                Array.Copy(data, offset, blk, 0, blk.Length);
                offset += blk.Length;
                dataBlocks.Add(blk);
                ecBlocks.Add(ComputeRsRemainder(blk, divisor));
            }
            for (int i = 0; i < spec.Group2Blocks; i++)
            {
                byte[] blk = new byte[spec.Group2DataCodewords];
                Array.Copy(data, offset, blk, 0, blk.Length);
                offset += blk.Length;
                dataBlocks.Add(blk);
                ecBlocks.Add(ComputeRsRemainder(blk, divisor));
            }

            var result = new List<byte>();
            int maxDataLen = Math.Max(spec.Group1DataCodewords, spec.Group2DataCodewords);
            for (int i = 0; i < maxDataLen; i++)
            {
                foreach (var blk in dataBlocks)
                    if (i < blk.Length) result.Add(blk[i]);
            }
            for (int i = 0; i < spec.EcCodewordsPerBlock; i++)
            {
                foreach (var ec in ecBlocks)
                    result.Add(ec[i]);
            }
            return result.ToArray();
        }

        private static byte[] ComputeRsDivisor(int degree)
        {
            byte[] result = new byte[degree];
            result[degree - 1] = 1;
            byte root = 1;
            for (int i = 0; i < degree; i++)
            {
                for (int j = 0; j < result.Length; j++)
                {
                    result[j] = GfMultiply(result[j], root);
                    if (j + 1 < result.Length)
                        result[j] ^= result[j + 1];
                }
                root = GfMultiply(root, 0x02);
            }
            return result;
        }

        private static byte[] ComputeRsRemainder(byte[] data, byte[] divisor)
        {
            byte[] result = new byte[divisor.Length];
            foreach (byte b in data)
            {
                byte factor = (byte)(b ^ result[0]);
                Array.Copy(result, 1, result, 0, result.Length - 1);
                result[result.Length - 1] = 0;
                for (int i = 0; i < divisor.Length; i++)
                    result[i] ^= GfMultiply(divisor[i], factor);
            }
            return result;
        }

        private static byte GfMultiply(byte x, byte y)
        {
            int z = 0;
            for (int i = 7; i >= 0; i--)
            {
                z = (z << 1) ^ ((z >> 7) * 0x11D);
                z ^= ((y >> i) & 1) * x;
            }
            return (byte)z;
        }

        private static void DrawFunctionPatterns(bool[,] m, bool[,] f, VersionSpec spec)
        {
            int size = m.GetLength(0);

            for (int i = 0; i < size; i++)
            {
                SetFunc(m, f, 6, i, i % 2 == 0);
                SetFunc(m, f, i, 6, i % 2 == 0);
            }

            DrawFinderPattern(m, f, 3, 3, size);
            DrawFinderPattern(m, f, size - 4, 3, size);
            DrawFinderPattern(m, f, 3, size - 4, size);

            int[] align = spec.Alignment;
            for (int i = 0; i < align.Length; i++)
            {
                for (int j = 0; j < align.Length; j++)
                {
                    if ((i == 0 && j == 0) || (i == 0 && j == align.Length - 1) || (i == align.Length - 1 && j == 0))
                        continue;
                    DrawAlignmentPattern(m, f, align[i], align[j]);
                }
            }

            DrawFormatBits(m, f, 0, size);
            if (spec.Version >= 7) DrawVersionBits(m, f, spec.Version, size);
        }

        private static void DrawFinderPattern(bool[,] m, bool[,] f, int cx, int cy, int size)
        {
            for (int dy = -4; dy <= 4; dy++)
            {
                for (int dx = -4; dx <= 4; dx++)
                {
                    int x = cx + dx, y = cy + dy;
                    if (x < 0 || x >= size || y < 0 || y >= size) continue;
                    int dist = Math.Max(Math.Abs(dx), Math.Abs(dy));
                    SetFunc(m, f, x, y, dist != 2 && dist != 4);
                }
            }
        }

        private static void DrawAlignmentPattern(bool[,] m, bool[,] f, int cx, int cy)
        {
            for (int dy = -2; dy <= 2; dy++)
            {
                for (int dx = -2; dx <= 2; dx++)
                {
                    int dist = Math.Max(Math.Abs(dx), Math.Abs(dy));
                    SetFunc(m, f, cx + dx, cy + dy, dist != 1);
                }
            }
        }

        private static void DrawFormatBits(bool[,] m, bool[,] f, int mask, int size)
        {
            int data = (1 << 3) | mask;
            int rem = data;
            for (int i = 0; i < 10; i++)
                rem = (rem << 1) ^ ((rem >> 9) * 0x537);
            int bits = ((data << 10) | rem) ^ 0x5412;

            for (int i = 0; i <= 5; i++) SetFunc(m, f, 8, i, GetBit(bits, i));
            SetFunc(m, f, 8, 7, GetBit(bits, 6));
            SetFunc(m, f, 8, 8, GetBit(bits, 7));
            SetFunc(m, f, 7, 8, GetBit(bits, 8));
            for (int i = 9; i < 15; i++) SetFunc(m, f, 14 - i, 8, GetBit(bits, i));

            for (int i = 0; i < 8; i++) SetFunc(m, f, size - 1 - i, 8, GetBit(bits, i));
            for (int i = 8; i < 15; i++) SetFunc(m, f, 8, size - 15 + i, GetBit(bits, i));
            SetFunc(m, f, 8, size - 8, true);
        }

        private static void DrawVersionBits(bool[,] m, bool[,] f, int version, int size)
        {
            int rem = version;
            for (int i = 0; i < 12; i++)
                rem = (rem << 1) ^ ((rem >> 11) * 0x1F25);
            int bits = (version << 12) | rem;

            for (int i = 0; i < 18; i++)
            {
                bool bit = GetBit(bits, i);
                int a = size - 11 + (i % 3);
                int b = i / 3;
                SetFunc(m, f, a, b, bit);
                SetFunc(m, f, b, a, bit);
            }
        }

        private static void DrawCodewords(bool[,] m, bool[,] f, byte[] data, int size)
        {
            int bitIdx = 0;
            int totalBits = data.Length * 8;
            for (int right = size - 1; right >= 1; right -= 2)
            {
                if (right == 6) right = 5;
                for (int vert = 0; vert < size; vert++)
                {
                    for (int j = 0; j < 2; j++)
                    {
                        int x = right - j;
                        bool upward = ((right + 1) & 2) == 0;
                        int y = upward ? size - 1 - vert : vert;
                        if (!f[y, x] && bitIdx < totalBits)
                        {
                            m[y, x] = ((data[bitIdx >> 3] >> (7 - (bitIdx & 7))) & 1) != 0;
                            bitIdx++;
                        }
                    }
                }
            }
        }

        private static void ApplyMask(bool[,] m, bool[,] f, int mask, int size)
        {
            for (int y = 0; y < size; y++)
            {
                for (int x = 0; x < size; x++)
                {
                    if (f[y, x]) continue;
                    bool invert = false;
                    switch (mask)
                    {
                        case 0: invert = (x + y) % 2 == 0; break;
                        case 1: invert = y % 2 == 0; break;
                        case 2: invert = x % 3 == 0; break;
                        case 3: invert = (x + y) % 3 == 0; break;
                        case 4: invert = (x / 3 + y / 2) % 2 == 0; break;
                        case 5: invert = (x * y) % 2 + (x * y) % 3 == 0; break;
                        case 6: invert = ((x * y) % 2 + (x * y) % 3) % 2 == 0; break;
                        case 7: invert = ((x + y) % 2 + (x * y) % 3) % 2 == 0; break;
                    }
                    if (invert) m[y, x] = !m[y, x];
                }
            }
        }

        private static int CalculatePenalty(bool[,] m, int size)
        {
            int penalty = 0;
            for (int y = 0; y < size; y++)
            {
                bool runColor = m[y, 0];
                int runLen = 1;
                for (int x = 1; x < size; x++)
                {
                    if (m[y, x] == runColor) { runLen++; if (runLen == 5) penalty += 3; else if (runLen > 5) penalty++; }
                    else { runColor = m[y, x]; runLen = 1; }
                }
            }
            for (int x = 0; x < size; x++)
            {
                bool runColor = m[0, x];
                int runLen = 1;
                for (int y = 1; y < size; y++)
                {
                    if (m[y, x] == runColor) { runLen++; if (runLen == 5) penalty += 3; else if (runLen > 5) penalty++; }
                    else { runColor = m[y, x]; runLen = 1; }
                }
            }
            for (int y = 0; y < size - 1; y++)
                for (int x = 0; x < size - 1; x++)
                    if (m[y, x] == m[y, x + 1] && m[y, x] == m[y + 1, x] && m[y, x] == m[y + 1, x + 1])
                        penalty += 3;
            return penalty;
        }

        private static void SetFunc(bool[,] m, bool[,] f, int x, int y, bool dark)
        {
            m[y, x] = dark;
            f[y, x] = true;
        }

        private static bool GetBit(int val, int idx)
        {
            return ((val >> idx) & 1) != 0;
        }
    }
}
