'use client'

import { useState, useEffect } from 'react'
import { invoke } from '@tauri-apps/api/core'

export default function TauriStatus() {
  const [serverStatus, setServerStatus] = useState<string>('Checking...')
  const [greeting, setGreeting] = useState<string>('')
  const [error, setError] = useState<string>('')

  useEffect(() => {
    checkServerStatus()
    getGreeting()
  }, [])

  const checkServerStatus = async () => {
    try {
      const status = await invoke<string>('get_server_status')
      setServerStatus(status)
    } catch (err) {
      setError('Not running in Tauri environment')
      setServerStatus('N/A - Running in browser mode')
    }
  }

  const getGreeting = async () => {
    try {
      const result = await invoke<string>('greet', { name: 'User' })
      setGreeting(result)
    } catch (err) {
      // Silently fail if not in Tauri
    }
  }

  return (
    <div className="tauri-status">
      <h2>Tauri Backend Status</h2>
      {error && <div className="error-message">{error}</div>}
      <div className="status-info">
        <p><strong>Server:</strong> {serverStatus}</p>
        {greeting && <p><strong>Message:</strong> {greeting}</p>}
      </div>
      <button onClick={checkServerStatus} className="refresh-button">
        Refresh Status
      </button>
    </div>
  )
}
