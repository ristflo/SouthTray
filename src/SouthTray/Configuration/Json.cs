using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;
using System.Windows.Forms;

namespace SouthTray
{
    // Minimal JSON reader: objects become Dictionary<string, object>, arrays List<object>, numbers double. Strict (RFC 8259):
    // the whole text must be one value (nothing after it), only JSON's escapes and numbers, at most 64 levels deep, 8 MB.
    sealed class Json
    {
        readonly string s; int i;
        Json(string text) { s = text; }
        public static object Parse(string text)
        {
            if (text.Length > 8 * 1048576) throw new FormatException("JSON: larger than 8 MB");
            Json j = new Json(text); j.Ws();
            object v = j.Value(0); j.Ws();
            if (j.i != text.Length) throw new FormatException("JSON: text after the end at " + j.i);
            return v;
        }
        public static Dictionary<string, object> Obj(object o) { return o as Dictionary<string, object>; }
        public static string Str(Dictionary<string, object> d, string key)
        {
            object v; if (d == null || !d.TryGetValue(key, out v) || v == null) return "";
            if (v is bool) return ((bool)v) ? "true" : "false";
            if (v is double) return ((double)v).ToString(CultureInfo.InvariantCulture);
            return v as string ?? "";
        }
        void Ws() { while (i < s.Length && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\n')) i++; }
        void Expect(char c) { if (i >= s.Length || s[i] != c) throw new FormatException("JSON: expected " + c + " at " + i); i++; }
        object Value(int depth)
        {
            if (depth > 64) throw new FormatException("JSON: nested deeper than 64 levels");
            if (i >= s.Length) throw new FormatException("JSON: unexpected end");
            char c = s[i];
            if (c == '{')
            {
                i++; Dictionary<string, object> d = new Dictionary<string, object>(); Ws();
                if (i < s.Length && s[i] == '}') { i++; return d; }
                while (true)
                {
                    Ws(); string k = Text(); Ws(); Expect(':'); Ws();
                    if (d.ContainsKey(k)) throw new FormatException("JSON: duplicate object member at " + i);
                    d.Add(k, Value(depth + 1)); Ws();
                    if (i < s.Length && s[i] == ',') { i++; continue; }
                    Expect('}'); return d;
                }
            }
            if (c == '[')
            {
                i++; List<object> l = new List<object>(); Ws();
                if (i < s.Length && s[i] == ']') { i++; return l; }
                while (true)
                {
                    Ws(); l.Add(Value(depth + 1)); Ws();
                    if (i < s.Length && s[i] == ',') { i++; continue; }
                    Expect(']'); return l;
                }
            }
            if (c == '"') return Text();
            if (string.CompareOrdinal(s, i, "true", 0, 4) == 0) { i += 4; return true; }
            if (string.CompareOrdinal(s, i, "false", 0, 5) == 0) { i += 5; return false; }
            if (string.CompareOrdinal(s, i, "null", 0, 4) == 0) { i += 4; return null; }
            Match m = Regex.Match(s.Substring(i, Math.Min(64, s.Length - i)), "^-?(0|[1-9][0-9]*)(\\.[0-9]+)?([eE][+-]?[0-9]+)?");
            if (!m.Success || m.Length == 0) throw new FormatException("JSON: unexpected character at " + i);
            i += m.Length;
            return double.Parse(m.Value, CultureInfo.InvariantCulture);
        }
        string Text()
        {
            Expect('"'); StringBuilder sb = new StringBuilder();
            while (true)
            {
                if (i >= s.Length) throw new FormatException("JSON: unterminated string");
                char c = s[i++];
                if (c == '"') break;
                if (c < 0x20) throw new FormatException("JSON: control character in a string at " + (i - 1));
                if (c != '\\') { sb.Append(c); continue; }
                if (i >= s.Length) throw new FormatException("JSON: unterminated string");
                char e = s[i++];
                switch (e)
                {
                    case 'n': sb.Append('\n'); break;
                    case 't': sb.Append('\t'); break;
                    case 'r': sb.Append('\r'); break;
                    case 'b': sb.Append('\b'); break;
                    case 'f': sb.Append('\f'); break;
                    case 'u':
                        int code;
                        if (i + 4 > s.Length || !int.TryParse(s.Substring(i, 4), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out code)) throw new FormatException("JSON: bad \\u escape at " + i);
                        sb.Append((char)code); i += 4; break;
                    case '"': case '\\': case '/': sb.Append(e); break;
                    default: throw new FormatException("JSON: unknown escape \\" + e + " at " + (i - 1));
                }
            }
            return sb.ToString();
        }
    }
}
