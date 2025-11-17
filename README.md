# Tauri + Next.js GRC Application

A modern Governance, Risk, and Compliance (GRC) application built with Tauri 2.0 and Next.js. This application combines a powerful Rust backend with a beautiful React-based frontend, featuring an embedded web server for enhanced functionality.

## Features

- **Tauri 2.0 Desktop Application**: Cross-platform desktop app with native performance
- **Next.js Frontend**: Modern React-based UI with Server-Side Generation (SSG)
- **Embedded Web Server**: Built-in HTTP server running on port 3000
- **TypeScript**: Full type safety across the application
- **GRC Compliance Tools**: STIG analysis, NIST 800-53 mapping, and compliance reporting

## Architecture

```
┌─────────────────────────────────────────┐
│         Tauri Desktop Window            │
│  ┌───────────────────────────────────┐  │
│  │     Next.js Frontend (React)      │  │
│  │  - TypeScript Components          │  │
│  │  - Responsive UI                  │  │
│  │  - GRC Management Tools           │  │
│  └───────────────────────────────────┘  │
│              ↕ Tauri API                 │
│  ┌───────────────────────────────────┐  │
│  │      Rust Backend + Web Server    │  │
│  │  - HTTP Server (tiny_http)        │  │
│  │  - Business Logic                 │  │
│  │  - File System Access             │  │
│  └───────────────────────────────────┘  │
└─────────────────────────────────────────┘
```

## Prerequisites

Before you begin, ensure you have the following installed:

1. **Node.js** (v18 or higher)
   ```bash
   node --version
   ```

2. **Rust** (latest stable)
   ```bash
   curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
   rustc --version
   ```

3. **System Dependencies**

   **Linux:**
   ```bash
   sudo apt update
   sudo apt install libwebkit2gtk-4.1-dev \
     build-essential \
     curl \
     wget \
     file \
     libssl-dev \
     libayatana-appindicator3-dev \
     librsvg2-dev
   ```

   **macOS:**
   ```bash
   xcode-select --install
   ```

   **Windows:**
   - Install [Microsoft Visual Studio C++ Build Tools](https://visualstudio.microsoft.com/visual-cpp-build-tools/)
   - Install [WebView2](https://developer.microsoft.com/en-us/microsoft-edge/webview2/)

## Installation

1. **Clone the repository** (if not already done)
   ```bash
   git clone <your-repo-url>
   cd 66453453
   ```

2. **Install Node.js dependencies**
   ```bash
   npm install
   ```

3. **Build the Next.js frontend**
   ```bash
   npm run build
   ```

## Development

### Running in Development Mode

1. **Start the Next.js development server** (optional, for frontend-only dev)
   ```bash
   npm run dev
   ```
   Visit `http://localhost:3000` in your browser

2. **Run the Tauri application**
   ```bash
   npm run tauri:dev
   ```
   This will:
   - Build the Next.js frontend
   - Compile the Rust backend
   - Launch the desktop application
   - Start the embedded web server on port 3000

### Project Structure

```
.
├── app/                          # Next.js app directory
│   ├── components/               # React components
│   │   └── TauriStatus.tsx      # Tauri status display
│   ├── grc/                     # GRC management pages
│   │   └── page.tsx
│   ├── layout.tsx               # Root layout
│   ├── page.tsx                 # Home page
│   └── globals.css              # Global styles
├── src-tauri/                   # Tauri/Rust backend
│   ├── src/
│   │   └── main.rs              # Main Rust application + web server
│   ├── icons/                   # Application icons
│   ├── Cargo.toml               # Rust dependencies
│   ├── tauri.conf.json          # Tauri configuration
│   └── build.rs                 # Build script
├── out/                         # Next.js build output (generated)
├── package.json                 # Node.js dependencies
├── next.config.js               # Next.js configuration
├── tsconfig.json                # TypeScript configuration
└── README.md                    # This file
```

## Building for Production

### Build the application

```bash
npm run tauri:build
```

This will create platform-specific installers in `src-tauri/target/release/bundle/`:

- **Windows**: `.msi` and `.exe` installers
- **macOS**: `.app` bundle and `.dmg` installer
- **Linux**: `.deb`, `.AppImage`, and other formats

### Customizing the Build

Edit `src-tauri/tauri.conf.json` to customize:
- Application name and identifier
- Window size and behavior
- Bundle settings
- Permissions and security settings

## Web Server API

The embedded web server runs on `http://127.0.0.1:3000` and provides:

### Endpoints

- `GET /` - Web interface home page
- `GET /api/status` - Server status check
  ```json
  {
    "status": "ok",
    "message": "GRC Application API is running",
    "version": "0.1.0"
  }
  ```

### Tauri Commands

The Rust backend exposes these commands to the frontend:

- `greet(name: string)` - Returns a greeting message
- `get_server_status()` - Returns web server status

## Usage

### Running the Application

1. **Desktop Mode**: Run `npm run tauri:dev` or launch the built executable
2. **Web Mode**: Run `npm run dev` and visit `http://localhost:3000`

### GRC Features

The application provides tools for:

1. **STIG Analysis**
   - Upload and parse CKL/CKLB files
   - Analyze security compliance
   - Generate compliance reports

2. **NIST 800-53 Mapping**
   - Map CCIs to NIST controls
   - Track control implementation
   - Audit compliance status

3. **Compliance Reporting**
   - Generate dashboards
   - Export reports
   - Visualize compliance metrics

## Development Tips

### Hot Reload

- Next.js frontend supports hot reload in development mode
- Rust backend requires recompilation (automatic with `tauri:dev`)

### Debugging

1. **Frontend**: Use browser DevTools (F12 in the Tauri window)
2. **Backend**: Check console output for Rust logs
3. **Server**: Test API endpoints with curl or Postman

```bash
# Test server status
curl http://127.0.0.1:3000/api/status
```

### Adding New Features

1. **Frontend**: Add components in `app/` directory
2. **Backend**: Add Rust commands in `src-tauri/src/main.rs`
3. **API**: Extend web server routes in the `start_web_server` function

## Troubleshooting

### Common Issues

**Build fails with "command not found"**
- Ensure Rust is installed: `rustc --version`
- Ensure Node.js is installed: `node --version`

**"Failed to start web server"**
- Port 3000 might be in use
- Change port in `src-tauri/src/main.rs` (search for `3000`)

**Icons not found**
- Generate icons: `npm run tauri icon path/to/icon.png`
- Or use default icons temporarily

**WebView2 not found (Windows)**
- Install from: https://developer.microsoft.com/en-us/microsoft-edge/webview2/

## Security Considerations

For GRC applications, consider:

1. **Data Protection**: Implement encryption for sensitive data
2. **Access Control**: Add authentication and authorization
3. **Audit Logging**: Track all compliance-related actions
4. **Network Security**: Use HTTPS for production web server
5. **Code Signing**: Sign executables for production deployment

## Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Submit a pull request

## License

[Specify your license here]

## Support

For issues and questions:
- Check the [Tauri Documentation](https://tauri.app/)
- Check the [Next.js Documentation](https://nextjs.org/docs)
- Review the troubleshooting section above

## Roadmap

- [ ] File upload functionality for STIG files
- [ ] Database integration for compliance tracking
- [ ] Advanced reporting with charts and graphs
- [ ] Multi-user support with authentication
- [ ] Export to Excel/PDF formats
- [ ] Integration with external GRC tools

---

Built with Tauri 2.0, Next.js 14, and Rust
