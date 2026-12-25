using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;

namespace SouthTray
{
    static partial class NordExtras
    {
        // Each record belongs to exactly one profile or backup and one JSON member.
        // Keep raw JSON literals so restoration preserves unknown protocol spellings and escapes.
        public sealed class ProfileJournal
        {
            sealed class Entry
            {
                public string File, Path, Original, Applied;
                public string Id { get { return File + "|" + Path; } }
            }

            readonly Dictionary<string, Entry> entries = new Dictionary<string, Entry>();
            readonly Dictionary<string, string> restoring = new Dictionary<string, string>();
            readonly List<string> problems = new List<string>();
            readonly string[] previous;
            static string FileName { get { return Path.Combine(ResetPaths.Dir, "southtray-profiles-v1.txt"); } }
            static string Encode(string literal) { return Convert.ToBase64String(Encoding.UTF8.GetBytes(literal)); }
            static string Decode(string text) { return new UTF8Encoding(false, true).GetString(Convert.FromBase64String(text)); }
            static bool IsProtocol(string path)
            {
                return path == "ConnectionProtocol" || path == "VpnProtocol" || path == "ConnectionQuery/Protocol";
            }
            static void Validate(string literal, bool protocol)
            {
                List<JsonSpan> spans = JsonScan.Scan("{\"value\":" + literal + "}");
                if (spans.Count != 1 || spans[0].Kind != (protocol ? 's' : 'b') || spans[0].Length != literal.Length)
                    throw new InvalidDataException("Invalid profile journal value.");
            }
            public ProfileJournal()
            {
                try { previous = File.ReadAllLines(FileName); }
                catch (FileNotFoundException) { return; }
                catch (DirectoryNotFoundException) { return; }
                foreach (string line in previous)
                {
                    string[] fields = line.Split('|');
                    if (fields.Length != 4 || !Regex.IsMatch(fields[0], @"^[0-9a-f]{8}\.json(\.bak)?$") ||
                        (!IsProtocol(fields[1]) && !IsSwitch(fields[1], Extra.All)))
                        throw new InvalidDataException("Invalid profile journal. Keep " + FileName + " for recovery.");
                    Entry e = new Entry { File = fields[0], Path = fields[1], Original = Decode(fields[2]), Applied = Decode(fields[3]) };
                    Validate(e.Original, IsProtocol(e.Path));
                    Validate(e.Applied, IsProtocol(e.Path));
                    entries.Add(e.Id, e);
                }
            }

            public bool HasProtocol
            {
                get { foreach (Entry e in entries.Values) if (IsProtocol(e.Path)) return true; return false; }
            }
            public void AddSwitches(Extra which, List<string> names)
            {
                foreach (Entry e in entries.Values)
                    if (IsSwitch(e.Path, which) && !names.Contains(e.Path)) names.Add(e.Path);
            }
            static string Literal(SettingsFile f, JsonSpan span) { return f.Text.Substring(span.Start, span.Length); }

            // Restoration never broadens a key to another file. An outside edit wins.
            internal void Plan(SettingsFile f, ICollection<string> restore, bool restoreProtocol,
                               List<KeyValuePair<JsonSpan, string>> edits)
            {
                string name = Path.GetFileName(f.Path).ToLowerInvariant();
                foreach (Entry e in entries.Values)
                {
                    if (e.File != name || !(IsProtocol(e.Path) ? restoreProtocol : restore.Contains(e.Path))) continue;
                    JsonSpan span = f.Get(Root + e.Path);
                    if (span == null) continue;
                    string current = Literal(f, span);
                    if (current != e.Applied && current != e.Original)
                    {
                        problems.Add(name + " " + e.Path + " changed outside SouthTray, left alone");
                        continue;
                    }
                    restoring[e.Id] = e.Original;
                    if (current != e.Original) edits.Add(new KeyValuePair<JsonSpan, string>(span, e.Original));
                }
                foreach (KeyValuePair<JsonSpan, string> edit in edits)
                {
                    string path = edit.Key.Path.Substring(Root.Length);
                    string id = name + "|" + path;
                    if (restoring.ContainsKey(id)) continue;
                    Entry e;
                    if (!entries.TryGetValue(id, out e))
                    {
                        e = new Entry { File = name, Path = path, Original = Literal(f, edit.Key) };
                        entries.Add(id, e);
                    }
                    e.Applied = edit.Value;
                }
            }

            static void Write(string[] lines)
            {
                if (lines == null || lines.Length == 0) { File.Delete(FileName); return; }
                string tmp = FileName + ".new";
                File.WriteAllLines(tmp, lines);
                if (File.Exists(FileName)) File.Replace(tmp, FileName, null);
                else File.Move(tmp, FileName);
            }
            public void Save()
            {
                List<string> lines = new List<string>();
                foreach (Entry e in entries.Values)
                    lines.Add(e.Id + "|" + Encode(e.Original) + "|" + Encode(e.Applied));
                lines.Sort(StringComparer.Ordinal);
                Write(lines.ToArray());
            }
            public void Undo() { Write(previous); }

            public List<string> Verify(ICollection<string> restore, bool restoreProtocol)
            {
                List<string> confirmed = new List<string>();
                Dictionary<string, SettingsFile> files = new Dictionary<string, SettingsFile>();
                foreach (Entry e in entries.Values)
                {
                    SettingsFile f;
                    if (!files.TryGetValue(e.File, out f))
                        files[e.File] = f = Load(Path.Combine(SettingsDir, e.File));
                    JsonSpan span = f.Ok ? f.Get(Root + e.Path) : null;
                    bool returning = IsProtocol(e.Path) ? restoreProtocol : restore.Contains(e.Path);
                    if (span == null || Literal(f, span) != (returning ? e.Original : e.Applied))
                        problems.Add(e.File + " " + e.Path + " could not be verified");
                    else if (returning && restoring.ContainsKey(e.Id)) confirmed.Add(e.Id);
                }
                foreach (string id in confirmed) entries.Remove(id);
                if (confirmed.Count > 0) Save();
                return problems;
            }
        }
    }
}
