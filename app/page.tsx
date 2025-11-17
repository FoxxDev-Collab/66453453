'use client'

import { useState, useEffect } from 'react'
import Link from 'next/link'
import TauriStatus from './components/TauriStatus'

export default function Home() {
  const [isTauri, setIsTauri] = useState(false)

  useEffect(() => {
    // Check if running in Tauri
    if (typeof window !== 'undefined') {
      setIsTauri('__TAURI__' in window)
    }
  }, [])

  return (
    <main className="container">
      <div className="content">
        <h1>GRC Application</h1>
        <p className="subtitle">Governance, Risk, and Compliance Management</p>

        <div className="status-card">
          <h2>System Status</h2>
          <div className="status-item">
            <span className="label">Platform:</span>
            <span className="value">{isTauri ? 'Tauri Desktop' : 'Web Browser'}</span>
          </div>
          <div className="status-item">
            <span className="label">Status:</span>
            <span className="value success">Running</span>
          </div>
        </div>

        {isTauri && <TauriStatus />}

        <div className="features">
          <h2>Features</h2>
          <div className="feature-grid">
            <Link href="/grc" className="feature-card">
              <h3>STIG Analysis</h3>
              <p>Security Technical Implementation Guide compliance checking</p>
            </Link>
            <div className="feature-card">
              <h3>NIST Mapping</h3>
              <p>NIST 800-53 control correlation and tracking</p>
            </div>
            <div className="feature-card">
              <h3>Compliance Reports</h3>
              <p>Generate comprehensive compliance reports and dashboards</p>
            </div>
            <div className="feature-card">
              <h3>Risk Assessment</h3>
              <p>Identify and track security risks and vulnerabilities</p>
            </div>
          </div>
        </div>
      </div>
    </main>
  )
}
