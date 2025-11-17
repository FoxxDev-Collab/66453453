// Prevents additional console window on Windows in release, DO NOT REMOVE!!
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::sync::{Arc, Mutex};
use std::thread;
use tiny_http::{Server, Response, Header};
use std::fs;
use std::path::PathBuf;

// Shared state for the web server
struct ServerState {
    port: u16,
    running: bool,
}

// Learn more about Tauri commands at https://tauri.app/v1/guides/features/command
#[tauri::command]
fn greet(name: &str) -> String {
    format!("Hello, {}! Welcome to the GRC Application.", name)
}

#[tauri::command]
fn get_server_status(state: tauri::State<Arc<Mutex<ServerState>>>) -> Result<String, String> {
    let server_state = state.lock().map_err(|e| e.to_string())?;
    Ok(format!(
        "Server running on port {} - Status: {}",
        server_state.port,
        if server_state.running { "Active" } else { "Inactive" }
    ))
}

// Start embedded web server
fn start_web_server(port: u16, state: Arc<Mutex<ServerState>>) {
    thread::spawn(move || {
        let address = format!("127.0.0.1:{}", port);
        let server = match Server::http(&address) {
            Ok(s) => {
                println!("Web server started on http://{}", address);
                if let Ok(mut st) = state.lock() {
                    st.running = true;
                }
                s
            }
            Err(e) => {
                eprintln!("Failed to start web server: {}", e);
                return;
            }
        };

        for request in server.incoming_requests() {
            let url = request.url().to_string();
            println!("Request: {} {}", request.method(), url);

            // Simple routing
            let response = if url == "/" || url.starts_with("/index") {
                Response::from_string(
                    r#"
                    <!DOCTYPE html>
                    <html>
                    <head>
                        <title>GRC Application - Web Server</title>
                        <style>
                            body {
                                font-family: Arial, sans-serif;
                                max-width: 800px;
                                margin: 50px auto;
                                padding: 20px;
                                background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
                                color: white;
                            }
                            .container {
                                background: rgba(255, 255, 255, 0.1);
                                backdrop-filter: blur(10px);
                                padding: 40px;
                                border-radius: 16px;
                                box-shadow: 0 8px 32px rgba(0, 0, 0, 0.1);
                            }
                            h1 { margin-top: 0; }
                            .status {
                                background: rgba(255, 255, 255, 0.2);
                                padding: 15px;
                                border-radius: 8px;
                                margin: 20px 0;
                            }
                            a {
                                color: #ffeb3b;
                                text-decoration: none;
                                font-weight: bold;
                            }
                            a:hover {
                                text-decoration: underline;
                            }
                        </style>
                    </head>
                    <body>
                        <div class="container">
                            <h1>GRC Application Web Server</h1>
                            <div class="status">
                                <p><strong>Status:</strong> Running</p>
                                <p><strong>Port:</strong> 3000</p>
                                <p><strong>Framework:</strong> Tauri 2.0 + Next.js</p>
                            </div>
                            <h2>Features</h2>
                            <ul>
                                <li>Embedded web server in Tauri application</li>
                                <li>Next.js frontend integration</li>
                                <li>GRC compliance management</li>
                                <li>STIG analysis capabilities</li>
                            </ul>
                            <p><a href="/api/status">Check API Status</a></p>
                        </div>
                    </body>
                    </html>
                    "#
                )
                .with_header(
                    Header::from_bytes(&b"Content-Type"[..], &b"text/html; charset=utf-8"[..])
                        .unwrap()
                )
            } else if url.starts_with("/api/status") {
                Response::from_string(
                    r#"{"status":"ok","message":"GRC Application API is running","version":"0.1.0"}"#
                )
                .with_header(
                    Header::from_bytes(&b"Content-Type"[..], &b"application/json"[..])
                        .unwrap()
                )
            } else if url.starts_with("/api/") {
                Response::from_string(
                    r#"{"error":"Not Found","message":"API endpoint not implemented"}"#
                )
                .with_status_code(404)
                .with_header(
                    Header::from_bytes(&b"Content-Type"[..], &b"application/json"[..])
                        .unwrap()
                )
            } else {
                Response::from_string("404 Not Found")
                    .with_status_code(404)
                    .with_header(
                        Header::from_bytes(&b"Content-Type"[..], &b"text/plain"[..])
                            .unwrap()
                    )
            };

            if let Err(e) = request.respond(response) {
                eprintln!("Failed to respond to request: {}", e);
            }
        }
    });
}

fn main() {
    // Initialize server state
    let server_state = Arc::new(Mutex::new(ServerState {
        port: 3000,
        running: false,
    }));

    // Start the embedded web server
    start_web_server(3000, Arc::clone(&server_state));

    tauri::Builder::default()
        .plugin(tauri_plugin_shell::init())
        .manage(server_state)
        .invoke_handler(tauri::generate_handler![greet, get_server_status])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
