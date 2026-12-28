using System;
using System.Collections.Generic;

namespace SouthTray
{
    // Settings from older versions are deliberately tolerant. New commands are strict.
    static class CommandLine
    {
        public static bool Valid(string command)
        {
            if (string.IsNullOrEmpty(command) || command.IndexOfAny(new char[] { '"', '\n', '\r', '\0', '|' }) >= 0) return false;
            string[] parts = command.Split(':');
            switch (parts[0])
            {
                case "connect": case "ovpn-connect": case "ovpn-config":
                    return parts.Length == 1 || (parts.Length == 2 && parts[1] == "quick") ||
                           (parts.Length == 3 && parts[1] == "group" && parts[2].Trim().Length > 0);
                case "disconnect": case "ovpn-disconnect": case "reset": case "give-back":
#if TESTHOOKS
                case "cancel-test": case "start-app": case "ovpn-authtest":
#endif
                    return parts.Length == 1;
                case "mesh": return parts.Length == 2 && (parts[1] == "on" || parts[1] == "off");
                case "ovpn-bypass": case "ovpn-only":
                    if (parts.Length < 2) return false;
                    foreach (string name in command.Substring(command.IndexOf(':') + 1).Split(','))
                        if (name.Trim().Length == 0) return false;
                    return true;
                default: return false;
            }
        }

        public static List<string> RouteNames(string arg)
        {
            List<string> names = new List<string>();
            if (!arg.Equals("none", StringComparison.OrdinalIgnoreCase))
                foreach (string name in arg.Split(',')) names.Add(Uri.UnescapeDataString(name.Trim()));
            return names;
        }
    }
}
