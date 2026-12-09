export const MAX_SCREENSHOT_EDGE = 1120;

// Actions are passed as JSON data. These scripts never evaluate action strings.
export const MAC_DESKTOP_SCRIPT = `
import CoreGraphics
import Foundation

struct Action: Decodable {
  let action: String
  let x: Int?
  let y: Int?
  let button: String?
  let key: String?
  let modifiers: [String]?
  let text: String?
  let direction: String?
  let lines: Int?
}

enum DesktopError: Error {
  case invalidAction, screenRecordingPermission, accessibilityPermission, inputEvent
}

func post(_ event: CGEvent?) throws {
  guard let event = event else { throw DesktopError.inputEvent }
  event.post(tap: .cghidEventTap)
}

func perform(_ action: Action) throws {
  if action.action == "screenshot" {
    guard CGPreflightScreenCaptureAccess() else { throw DesktopError.screenRecordingPermission }
    return
  }
  guard CGPreflightPostEventAccess() else { throw DesktopError.accessibilityPermission }
  switch action.action {
  case "click":
    guard let x = action.x, let y = action.y else { throw DesktopError.invalidAction }
    let bounds = CGDisplayBounds(CGMainDisplayID())
    let point = CGPoint(
      x: bounds.minX + (CGFloat(x) * (bounds.width - 1) / 1000).rounded(),
      y: bounds.minY + (CGFloat(y) * (bounds.height - 1) / 1000).rounded()
    )
    let buttons: [String: (CGMouseButton, CGEventType, CGEventType)] = [
      "left": (.left, .leftMouseDown, .leftMouseUp),
      "right": (.right, .rightMouseDown, .rightMouseUp),
      "middle": (.center, .otherMouseDown, .otherMouseUp),
    ]
    guard let (button, down, up) = buttons[action.button ?? "left"] else {
      throw DesktopError.invalidAction
    }
    for eventType in [down, up] {
      try post(CGEvent(mouseEventSource: nil, mouseType: eventType, mouseCursorPosition: point, mouseButton: button))
    }
  case "press":
    let keys: [String: CGKeyCode] = [
      "a": 0, "s": 1, "d": 2, "f": 3, "h": 4, "g": 5, "z": 6, "x": 7,
      "c": 8, "v": 9, "b": 11, "q": 12, "w": 13, "e": 14, "r": 15, "y": 16,
      "t": 17, "1": 18, "2": 19, "3": 20, "4": 21, "6": 22, "5": 23, "9": 25,
      "7": 26, "8": 28, "0": 29, "o": 31, "u": 32, "i": 34, "p": 35, "Enter": 36,
      "l": 37, "j": 38, "k": 40, "n": 45, "m": 46, "Tab": 48, "Space": 49,
      "Backspace": 51, "Escape": 53, "Home": 115, "PageUp": 116, "Delete": 117,
      "End": 119, "PageDown": 121, "Left": 123, "Right": 124, "Down": 125, "Up": 126,
    ]
    let modifiers: [String: CGEventFlags] = [
      "Shift": .maskShift, "Control": .maskControl, "Alt": .maskAlternate, "Meta": .maskCommand
    ]
    guard let key = action.key, let code = keys[key] else { throw DesktopError.invalidAction }
    let flags = (action.modifiers ?? []).compactMap { modifiers[$0] }.reduce(into: CGEventFlags()) { $0.formUnion($1) }
    for down in [true, false] {
      let event = CGEvent(keyboardEventSource: nil, virtualKey: code, keyDown: down)
      event?.flags = flags
      try post(event)
    }
  case "type":
    guard let text = action.text else { throw DesktopError.invalidAction }
    for scalar in text.unicodeScalars {
      let units = Array(String(scalar).utf16)
      guard let down = CGEvent(keyboardEventSource: nil, virtualKey: 0, keyDown: true),
            let up = CGEvent(keyboardEventSource: nil, virtualKey: 0, keyDown: false) else {
        throw DesktopError.inputEvent
      }
      down.keyboardSetUnicodeString(stringLength: units.count, unicodeString: units)
      try post(down)
      try post(up)
    }
  case "scroll":
    guard let lines = action.lines else { throw DesktopError.invalidAction }
    let delta = Int32(action.direction == "up" ? lines : -lines)
    try post(CGEvent(scrollWheelEvent2Source: nil, units: .line, wheelCount: 1, wheel1: delta, wheel2: 0, wheel3: 0))
  default:
    throw DesktopError.invalidAction
  }
}

do {
  guard let json = ProcessInfo.processInfo.environment["APEX_DESKTOP_ACTION"] else {
    throw DesktopError.invalidAction
  }
  try perform(JSONDecoder().decode(Action.self, from: Data(json.utf8)))
} catch DesktopError.screenRecordingPermission {
  exit(20)
} catch DesktopError.accessibilityPermission {
  exit(21)
} catch {
  exit(1)
}
`;

export const WINDOWS_DESKTOP_INTEROP = `
Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Runtime.InteropServices;
public static class ApexDesktop {
  [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
  [DllImport("user32.dll", SetLastError = true)]
  public static extern bool SetCursorPos(int x, int y);
  [DllImport("user32.dll", SetLastError = true)]
  private static extern uint SendInput(uint count, Input[] events, int size);

  [StructLayout(LayoutKind.Sequential)]
  private struct Mouse {
    public int X, Y;
    public uint Data, Flags, Time;
    public IntPtr ExtraInfo;
  }

  [StructLayout(LayoutKind.Sequential)]
  private struct Key {
    public ushort Code, Scan;
    public uint Flags, Time;
    public IntPtr ExtraInfo;
  }

  [StructLayout(LayoutKind.Explicit)]
  private struct Data {
    [FieldOffset(0)] public Mouse Mouse;
    [FieldOffset(0)] public Key Key;
  }

  [StructLayout(LayoutKind.Sequential)]
  private struct Input {
    public uint Type;
    public Data Data;
  }

  private static void Send(Input[] events) {
    if (SendInput((uint)events.Length, events, Marshal.SizeOf(typeof(Input))) != events.Length)
      throw new Win32Exception("Could not send desktop input");
  }

  private static Input KeyEvent(ushort code, ushort scan, uint flags) {
    return new Input { Type = 1, Data = new Data {
      Key = new Key { Code = code, Scan = scan, Flags = flags }
    }};
  }

  public static void TypeText(string text) {
    var events = new List<Input>();
    foreach (char character in text) {
      events.Add(KeyEvent(0, character, 4));
      events.Add(KeyEvent(0, character, 6));
    }
    Send(events.ToArray());
  }

  public static void Press(ushort key, ushort[] modifiers) {
    var events = new List<Input>();
    foreach (ushort modifier in modifiers) events.Add(KeyEvent(modifier, 0, modifier == 91 ? 1u : 0u));
    uint extended = key >= 33 && key <= 46 ? 1u : 0u;
    events.Add(KeyEvent(key, 0, extended));
    events.Add(KeyEvent(key, 0, extended | 2));
    for (int i = modifiers.Length - 1; i >= 0; --i)
      events.Add(KeyEvent(modifiers[i], 0, modifiers[i] == 91 ? 3u : 2u));
    Send(events.ToArray());
  }

  public static void MouseInput(uint flags, int data) {
    Send(new[] {new Input { Data = new Data { Mouse = new Mouse { Flags = flags, Data = unchecked((uint)data) } }}});
  }
}
'@
`;

export const WINDOWS_DESKTOP_SCRIPT = `
$ErrorActionPreference = 'Stop'
$action = ConvertFrom-Json -InputObject $env:APEX_DESKTOP_ACTION
if (![Environment]::UserInteractive -or [Diagnostics.Process]::GetCurrentProcess().SessionId -eq 0) {
  throw 'A Windows interactive user session is required'
}
${WINDOWS_DESKTOP_INTEROP}
[void][ApexDesktop]::SetProcessDPIAware()
Add-Type -AssemblyName System.Windows.Forms
$bounds = [System.Windows.Forms.Screen]::PrimaryScreen.Bounds
if ($bounds.Width -le 0 -or $bounds.Height -le 0) { throw 'No primary display is available' }

switch ($action.action) {
  'screenshot' {
    Add-Type -AssemblyName System.Drawing
    $bitmap = [Drawing.Bitmap]::new($bounds.Width, $bounds.Height)
    $graphics = [Drawing.Graphics]::FromImage($bitmap)
    $stream = [IO.MemoryStream]::new()
    try {
      $graphics.CopyFromScreen($bounds.X, $bounds.Y, 0, 0, $bitmap.Size)
      $scale = [Math]::Min(1, ${MAX_SCREENSHOT_EDGE} / [Math]::Max($bounds.Width, $bounds.Height))
      $width = [Math]::Max(1, [Math]::Round($bounds.Width * $scale))
      $height = [Math]::Max(1, [Math]::Round($bounds.Height * $scale))
      $image = [Drawing.Bitmap]::new($bitmap, [int]$width, [int]$height)
      try {
        $image.Save($stream, [Drawing.Imaging.ImageFormat]::Png)
      } finally {
        $image.Dispose()
      }
      [Console]::Write([Convert]::ToBase64String($stream.ToArray()))
    } finally {
      $stream.Dispose()
      $graphics.Dispose()
      $bitmap.Dispose()
    }
  }
  'click' {
    $x = $bounds.X + [Math]::Round($action.x * ($bounds.Width - 1) / 1000)
    $y = $bounds.Y + [Math]::Round($action.y * ($bounds.Height - 1) / 1000)
    if (![ApexDesktop]::SetCursorPos($x, $y)) { throw 'Could not position cursor' }
    $buttons = @{ left = 6; right = 24; middle = 96 }
    $button = if ($action.button) { $action.button } else { 'left' }
    [ApexDesktop]::MouseInput($buttons[$button], 0)
  }
  'press' {
    $keys = @{
      Enter=13; Escape=27; Tab=9; Space=32; Backspace=8; Delete=46;
      Home=36; End=35; PageUp=33; PageDown=34; Left=37; Up=38; Right=39; Down=40
    }
    $modifiers = @{ Control=17; Alt=18; Shift=16; Meta=91 }
    $key = if ($keys.ContainsKey($action.key)) { $keys[$action.key] } else { [char]$action.key.ToUpperInvariant() }
    $pressed = @($action.modifiers | Select-Object -Unique | ForEach-Object { if ($_) { $modifiers[$_] } })
    [ApexDesktop]::Press($key, $pressed)
  }
  'type' { [ApexDesktop]::TypeText($action.text) }
  'scroll' {
    $delta = if ($action.direction -eq 'up') { 120 } else { -120 }
    [ApexDesktop]::MouseInput(2048, $delta * $action.lines)
  }
}
`;
