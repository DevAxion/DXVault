using System.Text;

namespace DXVault.Server.Services;

/// <summary>
/// Self-contained ISO/IEC 18004 QR Code SVG generator (Byte mode, Error Correction Level L, Versions 1-10)
/// so TOTP QR codes render offline without third-party CDNs or NuGet packages.
/// </summary>
public static class QrCodeSvg
{
    private readonly record struct VersionSpec(int Version, int DataCodewords, int EcPerBlock, int NumBlocks, int[] AlignCenters);

    // Exact EC-Level L tables from ISO/IEC 18004 (supports up to 271 UTF-8 bytes at Version 10).
    private static readonly VersionSpec[] Versions =
    [
        new(1,  19,  7,  1, []),
        new(2,  34,  10, 1, [6, 18]),
        new(3,  55,  15, 1, [6, 22]),
        new(4,  80,  20, 1, [6, 26]),
        new(5,  108, 26, 1, [6, 30]),
        new(6,  136, 18, 2, [6, 34]),
        new(7,  156, 20, 2, [6, 22, 38]),
        new(8,  194, 24, 2, [6, 24, 42]),
        new(9,  232, 30, 2, [6, 26, 46]),
        new(10, 274, 18, 4, [6, 28, 50]),
    ];

    public static string GenerateSvg(string text, int quietZone = 4)
    {
        var payload = Encoding.UTF8.GetBytes(text);
        var spec = PickVersion(payload.Length);
        var size = 17 + 4 * spec.Version;

        var dataCodewords = BuildDataCodewords(payload, spec);
        var finalBits = InterleaveAndEncodeEC(dataCodewords, spec);

        var (modules, isFunction) = BuildBaseMatrix(size, spec);
        PlaceDataBits(modules, isFunction, size, finalBits);

        int bestMask = 0;
        int bestPenalty = int.MaxValue;
        bool[,]? bestModules = null;

        for (int mask = 0; mask < 8; mask++)
        {
            var candidate = CloneMatrix(modules, size);
            ApplyMask(candidate, isFunction, size, mask);
            DrawFormatBits(candidate, size, mask);
            int p = EvaluatePenalty(candidate, size);
            if (p < bestPenalty)
            {
                bestPenalty = p;
                bestMask = mask;
                bestModules = candidate;
            }
        }

        _ = bestMask;
        var m = bestModules!;
        int totalDim = size + quietZone * 2;
        var sb = new StringBuilder();
        sb.Append($"<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {totalDim} {totalDim}\" shape-rendering=\"crispEdges\" style=\"background:#fff;border-radius:6px;width:200px;height:200px;display:block;\">");
        sb.Append("<path fill=\"#000\" d=\"");
        for (int y = 0; y < size; y++)
        {
            for (int x = 0; x < size; x++)
            {
                if (m[y, x])
                {
                    sb.Append($"M{x + quietZone},{y + quietZone}h1v1h-1z");
                }
            }
        }
        sb.Append("\"/></svg>");
        return sb.ToString();
    }

    private static VersionSpec PickVersion(int byteLen)
    {
        foreach (var v in Versions)
        {
            int countBits = v.Version <= 9 ? 8 : 16;
            int neededBits = 4 + countBits + byteLen * 8;
            if (neededBits <= v.DataCodewords * 8)
                return v;
        }
        throw new ArgumentException($"Text too long for QR V10-L ({byteLen} bytes).");
    }

    private static byte[] BuildDataCodewords(byte[] payload, VersionSpec spec)
    {
        var bits = new List<int>(spec.DataCodewords * 8);
        AppendBits(bits, 0b0100, 4); // Byte mode
        int countBits = spec.Version <= 9 ? 8 : 16;
        AppendBits(bits, payload.Length, countBits);
        foreach (var b in payload)
            AppendBits(bits, b, 8);

        int capBits = spec.DataCodewords * 8;
        int termLen = Math.Min(4, capBits - bits.Count);
        AppendBits(bits, 0, termLen);
        while (bits.Count % 8 != 0)
            bits.Add(0);

        var bytes = new List<byte>(spec.DataCodewords);
        for (int i = 0; i < bits.Count; i += 8)
        {
            byte val = 0;
            for (int j = 0; j < 8; j++)
                val = (byte)((val << 1) | bits[i + j]);
            bytes.Add(val);
        }

        byte[] padBytes = [0xEC, 0x11];
        for (int idx = 0; bytes.Count < spec.DataCodewords; idx++)
            bytes.Add(padBytes[idx % 2]);

        return [.. bytes];
    }

    private static List<int> InterleaveAndEncodeEC(byte[] data, VersionSpec spec)
    {
        // Note: For Versions 1-10 at Level L, every group splits evenly into NumBlocks equal blocks
        // except Version 6? Wait: V10-L is 2 blocks of 68 + 2 blocks of 69 (68*2 + 69*2 = 274).
        int shortBlocks = spec.NumBlocks - (data.Length % spec.NumBlocks);
        int shortLen = data.Length / spec.NumBlocks;

        var dataBlocks = new List<byte[]>(spec.NumBlocks);
        var ecBlocks = new List<byte[]>(spec.NumBlocks);
        var rsDiv = ReedSolomonDivisor(spec.EcPerBlock);

        int pos = 0;
        for (int i = 0; i < spec.NumBlocks; i++)
        {
            int len = i < shortBlocks ? shortLen : shortLen + 1;
            var block = data.AsSpan(pos, len).ToArray();
            pos += len;
            dataBlocks.Add(block);
            ecBlocks.Add(ComputeReedSolomonEC(block, rsDiv));
        }

        var result = new List<int>((data.Length + spec.NumBlocks * spec.EcPerBlock + 2) * 8);
        int maxDataLen = dataBlocks.Max(b => b.Length);
        for (int col = 0; col < maxDataLen; col++)
        {
            foreach (var b in dataBlocks)
                if (col < b.Length)
                    AppendBits(result, b[col], 8);
        }
        for (int col = 0; col < spec.EcPerBlock; col++)
        {
            foreach (var ec in ecBlocks)
                AppendBits(result, ec[col], 8);
        }
        return result;
    }

    private static byte[] ReedSolomonDivisor(int degree)
    {
        var result = new byte[degree];
        result[degree - 1] = 1;
        int root = 1;
        for (int i = 0; i < degree; i++)
        {
            for (int j = 0; j < degree; j++)
            {
                result[j] = (byte)GfMul(result[j], root);
                if (j + 1 < degree)
                    result[j] ^= result[j + 1];
            }
            root = GfMul(root, 0x02);
        }
        return result;
    }

    private static byte[] ComputeReedSolomonEC(byte[] data, byte[] divisor)
    {
        var rem = new byte[divisor.Length];
        foreach (var b in data)
        {
            byte factor = (byte)(b ^ rem[0]);
            Array.Copy(rem, 1, rem, 0, rem.Length - 1);
            rem[^1] = 0;
            for (int i = 0; i < rem.Length; i++)
                rem[i] ^= (byte)GfMul(divisor[i], factor);
        }
        return rem;
    }

    private static int GfMul(int x, int y)
    {
        int z = 0;
        for (int i = 7; i >= 0; i--)
        {
            z = (z << 1) ^ ((z >> 7) * 0x11D);
            z ^= ((y >> i) & 1) * x;
        }
        return z;
    }

    private static (bool[,] modules, bool[,] isFunction) BuildBaseMatrix(int size, VersionSpec spec)
    {
        var m = new bool[size, size];
        var fn = new bool[size, size];

        // Timing patterns
        for (int i = 0; i < size; i++)
        {
            SetFn(m, fn, 6, i, i % 2 == 0);
            SetFn(m, fn, i, 6, i % 2 == 0);
        }

        // Finder patterns + separators
        DrawFinder(m, fn, size, 3, 3);
        DrawFinder(m, fn, size, size - 4, 3);
        DrawFinder(m, fn, size, 3, size - 4);

        // Alignment patterns
        var centers = spec.AlignCenters;
        for (int i = 0; i < centers.Length; i++)
        {
            for (int j = 0; j < centers.Length; j++)
            {
                bool corner = (i == 0 && j == 0) ||
                              (i == 0 && j == centers.Length - 1) ||
                              (i == centers.Length - 1 && j == 0);
                if (!corner)
                    DrawAlignment(m, fn, centers[i], centers[j]);
            }
        }

        // Format info reservation + dark module
        for (int i = 0; i < 9; i++)
        {
            if (i != 6) { fn[8, i] = true; fn[i, 8] = true; }
        }
        for (int i = size - 8; i < size; i++)
        {
            fn[8, i] = true;
            fn[i, 8] = true;
        }
        SetFn(m, fn, 8, size - 8, true);

        // Version info (Versions >= 7)
        if (spec.Version >= 7)
        {
            int rem = spec.Version;
            for (int i = 0; i < 12; i++)
                rem = (rem << 1) ^ ((rem >> 11) * 0x1F25);
            int bits = (spec.Version << 12) | rem;
            for (int i = 0; i < 18; i++)
            {
                bool bit = ((bits >> i) & 1) != 0;
                int a = size - 11 + i % 3;
                int b = i / 3;
                SetFn(m, fn, a, b, bit);
                SetFn(m, fn, b, a, bit);
            }
        }

        return (m, fn);
    }

    private static void DrawFinder(bool[,] m, bool[,] fn, int size, int cx, int cy)
    {
        for (int dy = -4; dy <= 4; dy++)
        {
            for (int dx = -4; dx <= 4; dx++)
            {
                int xx = cx + dx, yy = cy + dy;
                if (xx < 0 || xx >= size || yy < 0 || yy >= size) continue;
                int dist = Math.Max(Math.Abs(dx), Math.Abs(dy));
                SetFn(m, fn, xx, yy, dist != 2 && dist != 4);
            }
        }
    }

    private static void DrawAlignment(bool[,] m, bool[,] fn, int cx, int cy)
    {
        for (int dy = -2; dy <= 2; dy++)
            for (int dx = -2; dx <= 2; dx++)
                SetFn(m, fn, cx + dx, cy + dy, Math.Max(Math.Abs(dx), Math.Abs(dy)) != 1);
    }

    private static void PlaceDataBits(bool[,] m, bool[,] fn, int size, List<int> bits)
    {
        int idx = 0;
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
                    if (!fn[y, x] && idx < bits.Count)
                    {
                        m[y, x] = bits[idx] != 0;
                        idx++;
                    }
                    else if (!fn[y, x])
                    {
                        idx++;
                    }
                }
            }
        }
    }

    private static void ApplyMask(bool[,] m, bool[,] fn, int size, int mask)
    {
        for (int y = 0; y < size; y++)
        {
            for (int x = 0; x < size; x++)
            {
                if (fn[y, x]) continue;
                bool inv = mask switch
                {
                    0 => (x + y) % 2 == 0,
                    1 => y % 2 == 0,
                    2 => x % 3 == 0,
                    3 => (x + y) % 3 == 0,
                    4 => (x / 3 + y / 2) % 2 == 0,
                    5 => x * y % 2 + x * y % 3 == 0,
                    6 => (x * y % 2 + x * y % 3) % 2 == 0,
                    7 => ((x + y) % 2 + x * y % 3) % 2 == 0,
                    _ => false
                };
                m[y, x] ^= inv;
            }
        }
    }

    private static void DrawFormatBits(bool[,] m, int size, int mask)
    {
        // EC Level L = 0b01 -> data = (0b01 << 3) | mask
        int data = (1 << 3) | mask;
        int rem = data;
        for (int i = 0; i < 10; i++)
            rem = (rem << 1) ^ ((rem >> 9) * 0x537);
        int bits = ((data << 10) | rem) ^ 0x5412;

        // Copy 1: top-left finder perimeter (bit 0 at (8,0) .. bit 14 at (0,8))
        for (int i = 0; i <= 5; i++) m[i, 8] = ((bits >> i) & 1) != 0;
        m[7, 8] = ((bits >> 6) & 1) != 0;
        m[8, 8] = ((bits >> 7) & 1) != 0;
        m[8, 7] = ((bits >> 8) & 1) != 0;
        for (int i = 9; i < 15; i++) m[8, 14 - i] = ((bits >> i) & 1) != 0;

        // Copy 2: top-right horizontal (bits 0..7) and bottom-left vertical (bits 8..14)
        for (int i = 0; i < 8; i++) m[8, size - 1 - i] = ((bits >> i) & 1) != 0;
        for (int i = 8; i < 15; i++) m[size - 15 + i, 8] = ((bits >> i) & 1) != 0;
        m[size - 8, 8] = true;
    }

    private static int EvaluatePenalty(bool[,] m, int size)
    {
        int penalty = 0;
        for (int y = 0; y < size; y++)
        {
            int runLen = 1;
            for (int x = 1; x < size; x++)
            {
                if (m[y, x] == m[y, x - 1])
                {
                    runLen++;
                    if (runLen == 5) penalty += 3;
                    else if (runLen > 5) penalty++;
                }
                else runLen = 1;
            }
        }
        for (int x = 0; x < size; x++)
        {
            int runLen = 1;
            for (int y = 1; y < size; y++)
            {
                if (m[y, x] == m[y - 1, x])
                {
                    runLen++;
                    if (runLen == 5) penalty += 3;
                    else if (runLen > 5) penalty++;
                }
                else runLen = 1;
            }
        }
        return penalty;
    }

    private static void SetFn(bool[,] m, bool[,] fn, int x, int y, bool dark)
    {
        m[y, x] = dark;
        fn[y, x] = true;
    }

    private static bool[,] CloneMatrix(bool[,] src, int size)
    {
        var dst = new bool[size, size];
        Array.Copy(src, dst, src.Length);
        return dst;
    }

    private static void AppendBits(List<int> list, int val, int len)
    {
        for (int i = len - 1; i >= 0; i--)
            list.Add((val >> i) & 1);
    }
}
