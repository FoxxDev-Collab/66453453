'use client'

export default function GRCPage() {
  return (
    <main className="container">
      <div className="content">
        <h1>GRC Management</h1>
        <p className="subtitle">Governance, Risk, and Compliance Tools</p>

        <div className="grc-section">
          <h2>STIG Analysis</h2>
          <div className="tool-card">
            <h3>Upload STIG Files</h3>
            <p>Upload CKL or CKLB files for analysis</p>
            <button className="action-button">Select Files</button>
          </div>
        </div>

        <div className="grc-section">
          <h2>NIST 800-53 Controls</h2>
          <div className="tool-card">
            <h3>Control Mapping</h3>
            <p>Map CCIs to NIST 800-53 controls</p>
            <button className="action-button">View Controls</button>
          </div>
        </div>

        <div className="grc-section">
          <h2>Compliance Reports</h2>
          <div className="tool-card">
            <h3>Generate Reports</h3>
            <p>Create compliance dashboards and reports</p>
            <button className="action-button">Generate Report</button>
          </div>
        </div>
      </div>

      <style jsx>{`
        .grc-section {
          margin: 2rem 0;
        }

        .grc-section h2 {
          font-size: 1.5rem;
          margin-bottom: 1rem;
          color: #495057;
        }

        .tool-card {
          background: #f8f9fa;
          border-radius: 12px;
          padding: 1.5rem;
          border: 1px solid #e9ecef;
        }

        .tool-card h3 {
          font-size: 1.2rem;
          margin-bottom: 0.5rem;
          color: #333;
        }

        .tool-card p {
          color: #666;
          margin-bottom: 1rem;
        }

        .action-button {
          background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
          color: white;
          border: none;
          padding: 0.75rem 1.5rem;
          border-radius: 8px;
          font-size: 1rem;
          cursor: pointer;
          transition: transform 0.2s ease, box-shadow 0.2s ease;
        }

        .action-button:hover {
          transform: translateY(-2px);
          box-shadow: 0 4px 12px rgba(102, 126, 234, 0.4);
        }

        .action-button:active {
          transform: translateY(0);
        }
      `}</style>
    </main>
  )
}
