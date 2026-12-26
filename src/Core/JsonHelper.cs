using System;
using System.Collections;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Text;
using System.Text.RegularExpressions;
using System.Web.Script.Serialization;

namespace SingBoxMerger
{
    public static class JsonHelper
    {
        public static object Parse(string json)
        {
            var serializer = new JavaScriptSerializer
            {
                MaxJsonLength = int.MaxValue,
                RecursionLimit = 128
            };
            return serializer.DeserializeObject(json);
        }

        public static string Format(object value)
        {
            var sb = new StringBuilder(8192);
            WriteValue(sb, value, 0);
            sb.Append("\r\n");
            return sb.ToString();
        }

        private static void WriteValue(StringBuilder sb, object value, int indent)
        {
            if (value == null)
            {
                sb.Append("null");
                return;
            }

            var s = value as string;
            if (s != null)
            {
                WriteString(sb, s);
                return;
            }

            if (value is bool)
            {
                sb.Append((bool)value ? "true" : "false");
                return;
            }

            if (value is int || value is long || value is short || value is byte)
            {
                sb.Append(Convert.ToString(value, CultureInfo.InvariantCulture));
                return;
            }

            if (value is double || value is float || value is decimal)
            {
                if (value is double && (double.IsNaN((double)value) || double.IsInfinity((double)value)))
                {
                    sb.Append("0");
                    return;
                }
                if (value is float && (float.IsNaN((float)value) || float.IsInfinity((float)value)))
                {
                    sb.Append("0");
                    return;
                }
                sb.Append(Convert.ToString(value, CultureInfo.InvariantCulture));
                return;
            }

            var dict = value as IDictionary<string, object>;
            if (dict != null)
            {
                WriteDict(sb, dict, indent);
                return;
            }

            var enumerable = value as IEnumerable;
            if (enumerable != null)
            {
                WriteArray(sb, enumerable, indent);
                return;
            }

            WriteString(sb, Convert.ToString(value, CultureInfo.InvariantCulture));
        }

        private static void WriteDict(StringBuilder sb, IDictionary<string, object> dict, int indent)
        {
            if (dict.Count == 0)
            {
                sb.Append("{}");
                return;
            }

            sb.Append("{\r\n");
            int nextIndent = indent + 2;
            int idx = 0;
            foreach (var kv in dict)
            {
                if (idx++ > 0) sb.Append(",\r\n");
                sb.Append(' ', nextIndent);
                WriteString(sb, kv.Key);
                sb.Append(": ");
                WriteValue(sb, kv.Value, nextIndent);
            }
            sb.Append("\r\n");
            sb.Append(' ', indent);
            sb.Append('}');
        }

        private static void WriteArray(StringBuilder sb, IEnumerable enumerable, int indent)
        {
            var items = new List<object>();
            foreach (var item in enumerable) items.Add(item);

            if (items.Count == 0)
            {
                sb.Append("[]");
                return;
            }

            sb.Append("[\r\n");
            int nextIndent = indent + 2;
            for (int i = 0; i < items.Count; i++)
            {
                if (i > 0) sb.Append(",\r\n");
                sb.Append(' ', nextIndent);
                WriteValue(sb, items[i], nextIndent);
            }
            sb.Append("\r\n");
            sb.Append(' ', indent);
            sb.Append(']');
        }

        private static void WriteString(StringBuilder sb, string s)
        {
            sb.Append('"');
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
                        if (c < 0x20)
                            sb.AppendFormat(CultureInfo.InvariantCulture, "\\u{0:x4}", (int)c);
                        else
                            sb.Append(c);
                        break;
                }
            }
            sb.Append('"');
        }

        public static Dictionary<string, object> DeepCloneDict(Dictionary<string, object> src)
        {
            return (Dictionary<string, object>)DeepClone(src);
        }

        public static object DeepClone(object obj)
        {
            if (obj == null) return null;
            var dict = obj as Dictionary<string, object>;
            if (dict != null)
            {
                var copy = new Dictionary<string, object>(dict.Count);
                foreach (var kv in dict)
                {
                    copy[kv.Key] = DeepClone(kv.Value);
                }
                return copy;
            }
            var arr = obj as object[];
            if (arr != null)
            {
                var list = new List<object>(arr.Length);
                foreach (var item in arr) list.Add(DeepClone(item));
                return list;
            }
            var listObj = obj as IList;
            if (listObj != null)
            {
                var list = new List<object>(listObj.Count);
                foreach (var item in listObj) list.Add(DeepClone(item));
                return list;
            }
            return obj;
        }
    }
}
