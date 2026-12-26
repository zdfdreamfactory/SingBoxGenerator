using System;
using System.Collections;
using System.Collections.Generic;
using System.Globalization;
using System.Text;

namespace SingBoxMerger
{
    /// <summary>
    /// 零依赖安全 YAML 序列化器（专为 Mihomo 1.19+ YAML 输出设计）
    /// </summary>
    public static class YamlWriter
    {
        public static void WriteMap(StringBuilder sb, Dictionary<string, object> map, int indent)
        {
            string pad = new string(' ', indent);
            foreach (var kv in map)
            {
                string keyStr = FormatKey(kv.Key);
                object val = kv.Value;

                if (val == null)
                {
                    sb.Append(pad).Append(keyStr).AppendLine(": null");
                }
                else if (val is Dictionary<string, object>)
                {
                    var sub = (Dictionary<string, object>)val;
                    if (sub.Count == 0)
                    {
                        sb.Append(pad).Append(keyStr).AppendLine(": {}");
                    }
                    else
                    {
                        sb.Append(pad).Append(keyStr).AppendLine(":");
                        WriteMap(sb, sub, indent + 2);
                    }
                }
                else if (val is IList)
                {
                    var list = (IList)val;
                    if (list.Count == 0)
                    {
                        sb.Append(pad).Append(keyStr).AppendLine(": []");
                    }
                    else
                    {
                        sb.Append(pad).Append(keyStr).AppendLine(":");
                        WriteList(sb, list, indent + 2);
                    }
                }
                else
                {
                    sb.Append(pad).Append(keyStr).Append(": ").AppendLine(FormatScalar(val));
                }
            }
        }

        private static void WriteList(StringBuilder sb, IList list, int indent)
        {
            string pad = new string(' ', indent);
            foreach (var item in list)
            {
                if (item == null)
                {
                    sb.Append(pad).AppendLine("- null");
                }
                else if (item is Dictionary<string, object>)
                {
                    var sub = (Dictionary<string, object>)item;
                    if (sub.Count == 0)
                    {
                        sb.Append(pad).AppendLine("- {}");
                    }
                    else
                    {
                        bool first = true;
                        foreach (var kv in sub)
                        {
                            string keyStr = FormatKey(kv.Key);
                            string prefix = first ? (pad + "- ") : (pad + "  ");
                            first = false;
                            object v = kv.Value;
                            if (v is Dictionary<string, object>)
                            {
                                var nested = (Dictionary<string, object>)v;
                                if (nested.Count == 0)
                                    sb.Append(prefix).Append(keyStr).AppendLine(": {}");
                                else
                                {
                                    sb.Append(prefix).Append(keyStr).AppendLine(":");
                                    WriteMap(sb, nested, indent + 4);
                                }
                            }
                            else if (v is IList)
                            {
                                var nestedList = (IList)v;
                                if (nestedList.Count == 0)
                                    sb.Append(prefix).Append(keyStr).AppendLine(": []");
                                else
                                {
                                    sb.Append(prefix).Append(keyStr).AppendLine(":");
                                    WriteList(sb, nestedList, indent + 4);
                                }
                            }
                            else
                            {
                                sb.Append(prefix).Append(keyStr).Append(": ").AppendLine(FormatScalar(v));
                            }
                        }
                    }
                }
                else if (item is IList)
                {
                    var subList = (IList)item;
                    if (subList.Count == 0)
                    {
                        sb.Append(pad).AppendLine("- []");
                    }
                    else
                    {
                        sb.Append(pad).AppendLine("-");
                        WriteList(sb, subList, indent + 2);
                    }
                }
                else
                {
                    sb.Append(pad).Append("- ").AppendLine(FormatScalar(item));
                }
            }
        }

        private static string FormatKey(string key)
        {
            if (string.IsNullOrEmpty(key)) return "\"\"";
            if (NeedsQuoting(key)) return QuoteString(key);
            return key;
        }

        private static string FormatScalar(object val)
        {
            if (val == null) return "null";
            if (val is bool) return ((bool)val) ? "true" : "false";
            if (val is int || val is long || val is double || val is float || val is decimal)
                return Convert.ToString(val, CultureInfo.InvariantCulture);

            string s = Convert.ToString(val, CultureInfo.InvariantCulture) ?? "";
            if (NeedsQuoting(s)) return QuoteString(s);
            return s;
        }

        private static bool NeedsQuoting(string s)
        {
            if (string.IsNullOrEmpty(s)) return true;
            if (char.IsWhiteSpace(s[0]) || char.IsWhiteSpace(s[s.Length - 1])) return true;

            string lower = s.ToLowerInvariant();
            if (lower == "true" || lower == "false" || lower == "null" || lower == "~" ||
                lower == "yes" || lower == "no" || lower == "on" || lower == "off" ||
                lower == ".inf" || lower == "-.inf" || lower == "+.inf" || lower == ".nan")
                return true;

            double num;
            if (double.TryParse(s, NumberStyles.Any, CultureInfo.InvariantCulture, out num))
                return true;

            // YAML 1.2 十六进制 / 八进制 / 二进制整数、前导零数字串、下划线数字 (1_000)
            if (lower.StartsWith("0x") || lower.StartsWith("0o") || lower.StartsWith("0b") ||
                (s.Length > 1 && s[0] == '0' && char.IsDigit(s[1])))
                return true;
            if (s.IndexOf('_') > 0)
            {
                bool allDigitOrUnderscore = true;
                bool hasDigit = false;
                for (int i = 0; i < s.Length; i++)
                {
                    if (char.IsDigit(s[i])) hasDigit = true;
                    else if (s[i] != '_') { allDigitOrUnderscore = false; break; }
                }
                if (allDigitOrUnderscore && hasDigit) return true;
            }

            // ISO 8601 日期 / 时间戳（含短日期 2026-1-5，防止 Go yaml.v3 解析为 time.Time）
            if (System.Text.RegularExpressions.Regex.IsMatch(s, @"^\d{4}-\d{1,2}-\d{1,2}([T\s].*)?$"))
                return true;

            char first = s[0];
            if (first == '-' || first == '?' || first == ':' || first == ',' || first == '[' ||
                first == ']' || first == '{' || first == '}' || first == '#' || first == '&' ||
                first == '*' || first == '!' || first == '|' || first == '>' || first == '\'' ||
                first == '"' || first == '%' || first == '@' || first == '`' || first == '+')
                return true;

            for (int i = 0; i < s.Length; i++)
            {
                char c = s[i];
                if (c < 0x20 || c == 0x7F || (c >= 0x80 && c <= 0x9F) || c == '\u2028' || c == '\u2029' ||
                    c == '\r' || c == '\n' || c == '"' || c == '\\' || c == '#' ||
                    c == ':' || c == '[' || c == ']' || c == '{' || c == '}' || c == ',')
                    return true;
            }
            return false;
        }

        private static string QuoteString(string s)
        {
            var sb = new StringBuilder(s.Length + 4);
            sb.Append('"');
            for (int i = 0; i < s.Length; i++)
            {
                char c = s[i];
                switch (c)
                {
                    case '\\': sb.Append("\\\\"); break;
                    case '"': sb.Append("\\\""); break;
                    case '\r': sb.Append("\\r"); break;
                    case '\n': sb.Append("\\n"); break;
                    case '\t': sb.Append("\\t"); break;
                    default:
                        if (c < 0x20 || c == 0x7F || (c >= 0x80 && c <= 0x9F) || c == '\u2028' || c == '\u2029')
                            sb.AppendFormat("\\u{0:x4}", (int)c);
                        else
                            sb.Append(c);
                        break;
                }
            }
            sb.Append('"');
            return sb.ToString();
        }
    }
}
