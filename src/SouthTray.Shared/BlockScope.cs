using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;

namespace SouthTray
{
    // "Block traffic while the VPN is interrupted": which traffic belongs into the tunnel, and so is blocked outside it.
    // One line of text between the tray and the helper: "all [networks that go out directly]" or "only <networks>".
    sealed class BlockScope
    {
        public const int MostNetworks = 1000;
        public bool Only;                                      // only these networks belong into the tunnel; else all but these
        public readonly List<string> Networks = new List<string>();      // a.b.c.d/n
        // false: nothing is routed into the tunnel, so there is nothing to block
        public bool Any { get { return !Only || Networks.Count > 0; } }

        // from the key of a way to route (OpenVpn.BypassKey): "only a b end" or "a b end"; "" is everything
        public static string FromPolicy(string policy)
        {
            List<string> words = new List<string>((policy ?? "").Split(new char[] { ' ' }, StringSplitOptions.RemoveEmptyEntries));
            bool only = words.Count > 0 && words[0] == "only";
            if (only) words.RemoveAt(0);
            words.RemoveAll(delegate(string w) { return w == "end"; });
            words.Insert(0, only ? "only" : "all");
            return string.Join(" ", words.ToArray());
        }
        // null when it is not understood: the helper acts on nothing it does not know exactly
        public static BlockScope Parse(string text)
        {
            string[] words = (text ?? "").Split(' ');
            if ((words[0] != "all" && words[0] != "only") || words.Length > MostNetworks + 1) return null;
            BlockScope s = new BlockScope(); s.Only = words[0] == "only";
            for (int i = 1; i < words.Length; i++)
            {
                uint address; int prefix;
                if (!Network(words[i], out address, out prefix)) return null;
                s.Networks.Add(words[i]);
            }
            return s;
        }
        // a.b.c.d/n without host bits, n from 1 to 32
        public static bool Network(string text, out uint address, out int prefix)
        {
            address = 0; prefix = 0;
            Match m = Regex.Match(text ?? "", @"\A(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})/(\d{1,2})\z", RegexOptions.CultureInvariant);
            if (!m.Success) return false;
            for (int i = 1; i <= 4; i++) { int o = int.Parse(m.Groups[i].Value); if (o > 255) return false; address = (address << 8) | (uint)o; }
            prefix = int.Parse(m.Groups[5].Value);
            return prefix >= 1 && prefix <= 32 && (address & ~Mask(prefix)) == 0;
        }
        public static uint Mask(int prefix) { return prefix >= 32 ? 0xFFFFFFFFu : ~(0xFFFFFFFFu >> prefix); }
    }

    // The pipe between the two, one for each account. The tray asks, the helper answers each line with one line:
    //   "scope <BlockScope>"  -> "on", or "failed <why>"
    //   "alive"               -> "on"
    //   "release"             -> "released": the filters are gone, the helper ends
    static class BlockPipe
    {
        public static string Name(string sid) { return "SouthTray-block-" + sid; }
        [DllImport("kernel32.dll")] static extern bool QueryUnbiasedInterruptTime(out ulong time);
        // seconds this PC has been awake: a sleep of the PC is not silence of the other side
        public static double Awake() { ulong t; QueryUnbiasedInterruptTime(out t); return t / 1e7; }
    }
}
