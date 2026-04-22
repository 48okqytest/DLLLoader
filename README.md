# DLL Loader

A professional Windows DLL injector with a modern dark-themed GUI.

## Features

- **Process List**: Browse all running processes with PID, name, and path
- **DLL Injection**: Inject any DLL into selected process
- **Modern UI**: Dark theme with flat, professional design
- **Multiple Injection Methods**: Support for LoadLibrary injection

## Usage

1. Select a process from the list
2. Click "Browse" to select a DLL file
3. Click "Inject" to load the DLL into the target process
4. Check status in the log window

## Building

### Requirements
- Windows SDK
- Visual Studio 2022 or MinGW-w64

### Build Commands

**Visual Studio (Developer Command Prompt):**
```
cl /EHsc /W4 /O2 source.cpp /link /subsystem:windows user32.lib kernel32.lib
```

**MinGW:**
```
g++ -o DLLLoader.exe source.cpp -static -lwin32 -lkernel32 -luser32 -mwindows
```

### Pre-built
Download the latest release from the Releases tab.

## Technical Details

The injector uses `LoadLibrary` via `CreateRemoteThread` to load DLLs into target processes. The target process must have appropriate permissions.

**Note**: Administrator privileges may be required for some processes.

## License

MIT License - Use responsibly and only on systems you own or have permission to test.