using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;

namespace SouthTray
{
    // Checks a whole document strictly (RFC 8259: no trailing text, known escapes only, at most 64 levels) and records where
    // each member value of an object is: "SettingsDto/ConnectionQuery/Protocol" -> kind, position, length, text. Used to
    // change single values of NordVPN's settings while every other byte of the file stays as it was.
    sealed class JsonSpan { public string Path = "", Text = ""; public char Kind; public int Start, Length; }
    sealed class JsonScan
    {
        readonly string s; int i;
        readonly List<JsonSpan> spans = new List<JsonSpan>();
        JsonScan(string text) { s = text; }
        public static List<JsonSpan> Scan(string text)
        {
            JsonScan j = new JsonScan(text);
            j.Ws(); j.Value("", 0); j.Ws();
            if (j.i != text.Length) throw new FormatException("JSON: text after the end at " + j.i);
            return j.spans;
        }
        void Ws() { while (i < s.Length && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\n')) i++; }
        void Expect(char c) { if (i >= s.Length || s[i] != c) throw new FormatException("JSON: expected " + c + " at " + i); i++; }
        char Value(string path, int depth)
        {
            if (depth > 64) throw new FormatException("JSON: nested deeper than 64 levels");
            if (i >= s.Length) throw new FormatException("JSON: unexpected end");
            char c = s[i];
            if (c == '{')
            {
                i++; Ws();
                if (i < s.Length && s[i] == '}') { i++; return 'o'; }
                HashSet<string> keys = new HashSet<string>(StringComparer.Ordinal);
                while (true)
                {
                    Ws(); string k = Str(); Ws(); Expect(':'); Ws();
                    if (!keys.Add(k)) throw new FormatException("JSON: duplicate object member at " + i);
                    k = k.Replace("~", "~0").Replace("/", "~1");
                    int start = i; string member = path.Length == 0 ? k : path + "/" + k;
                    char kind = Value(member, depth + 1);
                    JsonSpan sp = new JsonSpan(); sp.Path = member; sp.Kind = kind; sp.Start = start; sp.Length = i - start;
                    sp.Text = kind == 's' ? StrAt(start) : s.Substring(start, Math.Min(i - start, 64));
                    spans.Add(sp);
                    Ws();
                    if (i < s.Length && s[i] == ',') { i++; continue; }
                    Expect('}'); return 'o';
                }
            }
            if (c == '[')
            {
                i++; Ws();
                if (i < s.Length && s[i] == ']') { i++; return 'a'; }
                while (true)
                {
                    Ws(); Value(path + "[]", depth + 1); Ws();
                    if (i < s.Length && s[i] == ',') { i++; continue; }
                    Expect(']'); return 'a';
                }
            }
            if (c == '"') { Str(); return 's'; }
            if (string.CompareOrdinal(s, i, "true", 0, 4) == 0) { i += 4; return 'b'; }
            if (string.CompareOrdinal(s, i, "false", 0, 5) == 0) { i += 5; return 'b'; }
            if (string.CompareOrdinal(s, i, "null", 0, 4) == 0) { i += 4; return 'z'; }
            Match m = Regex.Match(s.Substring(i, Math.Min(64, s.Length - i)), "^-?(0|[1-9][0-9]*)(\\.[0-9]+)?([eE][+-]?[0-9]+)?");
            if (!m.Success || m.Length == 0) throw new FormatException("JSON: unexpected character at " + i);
            i += m.Length; return 'n';
        }
        string StrAt(int at) { int keep = i; i = at; string r = Str(); i = keep; return r; }
        string Str()
        {
            Expect('"'); StringBuilder sb = new StringBuilder();
            while (true)
            {
                if (i >= s.Length) throw new FormatException("JSON: unterminated string");
                char c = s[i++];
                if (c == '"') return sb.ToString();
                if (c < 0x20) throw new FormatException("JSON: control character in a string at " + (i - 1));
                if (c != '\\') { sb.Append(c); continue; }
                if (i >= s.Length) throw new FormatException("JSON: unterminated string");
                char e = s[i++];
                switch (e)
                {
                    case '"': sb.Append('"'); break;
                    case '\\': sb.Append('\\'); break;
                    case '/': sb.Append('/'); break;
                    case 'b': sb.Append('\b'); break;
                    case 'f': sb.Append('\f'); break;
                    case 'n': sb.Append('\n'); break;
                    case 'r': sb.Append('\r'); break;
                    case 't': sb.Append('\t'); break;
                    case 'u':
                        int code;
                        if (i + 4 > s.Length || !int.TryParse(s.Substring(i, 4), System.Globalization.NumberStyles.AllowHexSpecifier, System.Globalization.CultureInfo.InvariantCulture, out code)) throw new FormatException("JSON: bad \\u escape at " + i);
                        sb.Append((char)code); i += 4; break;
                    default: throw new FormatException("JSON: unknown escape \\" + e + " at " + (i - 1));
                }
            }
        }
    }
}
