import { useEffect, useRef, useState } from 'react'
import './App.css'

const API_URL = import.meta.env.VITE_API_URL || 'http://127.0.0.1:8000'

const STATUS_LABELS = {
  pass: 'Passed',
  success: 'Passed',
  valid: 'Valid',
  warning: 'Warning',
  partial: 'Partial',
  fail: 'Failed',
  critical: 'Critical',
  error: 'Error',
  invalid: 'Invalid',
  info: 'Info',
  not_checked: 'Not checked',
  not_found: 'Not found',
  missing: 'Missing',
  unverifiable: 'Unverifiable',
  revoked: 'Revoked',
  invalid_input: 'Invalid input',
}

// Maps an API status to one of four visual tones.
function toneFor(status) {
  const value = (status || '').toLowerCase()
  if (['pass', 'success', 'valid'].includes(value)) return 'good'
  if (['fail', 'critical', 'invalid', 'revoked', 'missing', 'error'].includes(value)) return 'bad'
  if (['warning', 'partial', 'unverifiable', 'not_found'].includes(value)) return 'warn'
  return 'neutral'
}

const FINDING_TITLES = {
  spf_missing: 'No SPF record',
  spf_dns_error: 'SPF lookup failed',
  spf_multiple_records: 'More than one SPF record',
  spf_invalid_syntax: 'SPF record has invalid syntax',
  spf_multiple_all: 'SPF has more than one "all"',
  spf_missing_all: 'SPF has no "all" mechanism',
  spf_permissive_all: 'SPF allows any sender (+all)',
  spf_neutral_all: 'SPF gives no clear policy (?all)',
  spf_softfail_all: 'SPF soft-fails unlisted senders (~all)',
  spf_ptr_deprecated: 'SPF uses the deprecated ptr mechanism',
  spf_analysis_error: 'SPF could not be fully analysed',
  spf_analysis_warning: 'SPF analysis is incomplete',
  spf_dns_lookup_limit: 'SPF exceeds the 10-lookup limit',
  dkim_not_checked: 'DKIM was not checked',
  dkim_invalid_selector_input: 'Selectors were not valid',
  dkim_not_found: 'DKIM selector not found',
  dkim_unverifiable: 'DKIM lookup could not be completed',
  dkim_invalid_input: 'Invalid DKIM selector',
  dkim_invalid: 'DKIM record is invalid',
  dkim_revoked: 'DKIM key has been revoked',
  dmarc_missing: 'No DMARC record',
  dmarc_warning: 'DMARC needs attention',
  dmarc_error: 'DMARC could not be checked',
}

function BrandMark() {
  return (
    <svg className="brand-mark" viewBox="0 0 32 32" fill="none" aria-hidden="true">
      <rect width="32" height="32" rx="8" fill="currentColor" />
      <rect x="6.5" y="9" width="19" height="14" rx="2.5" stroke="var(--paper)" strokeWidth="1.5" />
      <path d="M7.5 11l8.5 6.5L24.5 11" stroke="var(--paper)" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" />
      <circle cx="24" cy="23" r="4.5" fill="var(--good)" stroke="currentColor" strokeWidth="1.5" />
      <path d="M22.1 23.1l1.3 1.3 2.5-2.7" stroke="#fff" strokeWidth="1.3" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  )
}

const ICON_PROPS = {
  width: 22,
  height: 22,
  viewBox: '0 0 24 24',
  fill: 'none',
  stroke: 'currentColor',
  strokeWidth: 1.4,
  strokeLinecap: 'round',
  strokeLinejoin: 'round',
  'aria-hidden': true,
}

function ProtocolIcon({ type }) {
  if (type === 'spf') {
    return (
      <svg {...ICON_PROPS}>
        <rect x="3.5" y="4.5" width="17" height="6" rx="1.5" />
        <rect x="3.5" y="13.5" width="17" height="6" rx="1.5" />
        <path d="M7 7.5h.01M7 16.5h.01M11 7.5h5M11 16.5h5" />
      </svg>
    )
  }

  if (type === 'dkim') {
    return (
      <svg {...ICON_PROPS}>
        <circle cx="8" cy="12" r="3.5" />
        <path d="M11.5 12H21M17.5 12v3M20.5 12v2" />
      </svg>
    )
  }

  return (
    <svg {...ICON_PROPS}>
      <path d="M12 3.5l7.5 2.7v5.6c0 4.4-3 7.6-7.5 8.7-4.5-1.1-7.5-4.3-7.5-8.7V6.2L12 3.5z" />
      <path d="M8.8 12l2.2 2.2 4.2-4.4" />
    </svg>
  )
}

function StatusBadge({ status }) {
  const value = (status || 'unknown').toLowerCase()

  return (
    <span className={`badge tone-${toneFor(value)}`}>
      <span className="badge-dot" aria-hidden="true" />
      {STATUS_LABELS[value] || value.replaceAll('_', ' ')}
    </span>
  )
}

function CopyButton({ value, label = 'Copy' }) {
  const [copied, setCopied] = useState(false)

  async function handleCopy() {
    try {
      await navigator.clipboard.writeText(value)
      setCopied(true)
      setTimeout(() => setCopied(false), 1500)
    } catch {
      setCopied(false)
    }
  }

  return (
    <button
      type="button"
      className="copy-button"
      onClick={handleCopy}
      disabled={!value}
      aria-label={copied ? 'Copied' : label}
    >
      {copied ? 'Copied' : label}
    </button>
  )
}

function RecordBlock({ value }) {
  return (
    <div className="record-block">
      <code>{value}</code>
      <CopyButton value={value} />
    </div>
  )
}

function ProtocolCard({ type, name, description, status, record, children }) {
  const label = type.toUpperCase()

  return (
    <article className={`protocol-card tone-${toneFor(status)}`}>
      <div className="protocol-top">
        <span className="protocol-icon">
          <ProtocolIcon type={type} />
        </span>
        <StatusBadge status={status} />
      </div>

      <div className="protocol-heading">
        <h3>{label}</h3>
        <span>{name}</span>
      </div>
      <p className="protocol-description">{description}</p>

      <div className="protocol-body">
        {record ? <RecordBlock value={record} /> : children}
      </div>
    </article>
  )
}

function SelectorHelp() {
  return (
    <details className="help-details">
      <summary>How to find your selector</summary>
      <ol>
        <li>Send yourself an email from your domain.</li>
        <li>Open the message and choose “Show original” or “View headers”.</li>
        <li>
          Find the <code>DKIM-Signature</code> header and look for{' '}
          <code>s=</code>. If it reads <code>s=selector1</code>, the selector
          is <code>selector1</code>.
        </li>
      </ol>
    </details>
  )
}

function FindingCard({ finding, index }) {
  const title =
    FINDING_TITLES[finding.code] ||
    `${finding.check?.toUpperCase() || 'General'} finding`

  return (
    <article className={`finding tone-${toneFor(finding.severity)}`}>
      <header className="finding-head">
        <span className="finding-index">{String(index + 1).padStart(2, '0')}</span>
        <h4>{title}</h4>
        <StatusBadge status={finding.severity} />
      </header>

      <div className="finding-body">
        <section>
          <h5>What we found</h5>
          <p>{finding.message}</p>
          <span className="finding-code">
            {finding.selector ? `selector ${finding.selector} · ` : ''}
            {finding.code}
          </span>
        </section>

        {finding.why_it_matters && (
          <section>
            <h5>Why it matters</h5>
            <p>{finding.why_it_matters}</p>
          </section>
        )}

        {finding.recommendation && (
          <section className="callout">
            <h5>Recommended action</h5>
            <p>{finding.recommendation}</p>
          </section>
        )}

        {finding.dns_example && (
          <section>
            <h5>DNS example</h5>
            <p>{finding.dns_example.label}</p>

            <div className="example-records">
              <div>
                <span className="mini-label">Current record</span>
                <RecordBlock value={finding.dns_example.current_record} />
              </div>
              <div>
                <span className="mini-label">Optional alternative to review</span>
                <RecordBlock value={finding.dns_example.alternative_record} />
              </div>
            </div>

            <p className="note">{finding.dns_example.note}</p>
          </section>
        )}

        {(finding.caution || finding.verification) && (
          <div className="guidance">
            {finding.caution && (
              <section>
                <h5>Before you change anything</h5>
                <p>{finding.caution}</p>
              </section>
            )}
            {finding.verification && (
              <section>
                <h5>How to verify</h5>
                <p>{finding.verification}</p>
              </section>
            )}
          </div>
        )}
      </div>
    </article>
  )
}

function Overview() {
  const items = [
    {
      type: 'spf',
      title: 'SPF',
      text: 'Lists the servers allowed to send email for your domain.',
    },
    {
      type: 'dkim',
      title: 'DKIM',
      text: 'Signs outgoing mail so receivers can detect tampering.',
    },
    {
      type: 'dmarc',
      title: 'DMARC',
      text: 'Tells receivers what to do when SPF and DKIM checks fail.',
    },
  ]

  return (
    <section className="overview" aria-label="What gets checked">
      <h2 className="section-label">What gets checked</h2>
      <div className="overview-grid">
        {items.map((item) => (
          <div className="overview-item" key={item.type}>
            <span className="protocol-icon">
              <ProtocolIcon type={item.type} />
            </span>
            <h3>{item.title}</h3>
            <p>{item.text}</p>
          </div>
        ))}
      </div>
    </section>
  )
}

function App() {
  const [domain, setDomain] = useState('')
  const [selectors, setSelectors] = useState('')
  const [audit, setAudit] = useState(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const [activeFindingTab, setActiveFindingTab] = useState('')
  const resultsRef = useRef(null)

  // Bring a fresh report into view once it renders.
  useEffect(() => {
    if (audit && resultsRef.current) {
      resultsRef.current.scrollIntoView({ behavior: 'smooth', block: 'start' })
    }
  }, [audit])

  async function runAudit(event) {
    event.preventDefault()
    setError('')

    const cleanDomain = domain.trim()

    if (!cleanDomain) {
      setError('Please enter a domain name.')
      return
    }

    const selectorList = selectors
      .split(',')
      .map((item) => item.trim())
      .filter(Boolean)

    setLoading(true)

    try {
      const response = await fetch(`${API_URL}/api/audits`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json',
        },
        body: JSON.stringify({
          domain: cleanDomain,
          selectors: selectorList,
        }),
      })

      const data = await response.json()

      if (!response.ok) {
        const detail = data.detail
        throw new Error(
          Array.isArray(detail)
            ? detail.map((item) => item.msg).join(', ')
            : typeof detail === 'string'
              ? detail
              : 'The audit request failed.',
        )
      }

      // The API reports bad input as a normal response; show it as an error
      // instead of rendering an empty report.
      if (data.overall_status === 'invalid_input') {
        setAudit(null)
        setError(data.errors?.[0] || 'Enter a valid domain, such as example.com.')
        return
      }

      setActiveFindingTab('')
      setAudit(data)
    } catch (err) {
      setError(
        err.message === 'Failed to fetch'
          ? 'Could not reach the audit service. Check that the API is running and that CORS allows this origin.'
          : err.message,
      )
    } finally {
      setLoading(false)
    }
  }

  const checks = audit?.checks || {}
  const findings = audit?.findings || []

  const informationalFindings = findings.filter(
    (finding) => finding.severity === 'info',
  )

  const criticalFindings = findings.filter((finding) =>
    ['critical', 'fail'].includes(finding.severity),
  )

  const warningFindings = findings.filter(
    (finding) =>
      finding.severity !== 'info' &&
      !['critical', 'fail'].includes(finding.severity),
  )

  const findingTabs = [
    { id: 'critical', label: 'Critical', items: criticalFindings },
    { id: 'warning', label: 'Warnings', items: warningFindings },
    { id: 'info', label: 'Notes', items: informationalFindings },
  ]

  // Open on the most severe tab that has findings.
  const defaultFindingTab =
    findingTabs.find((tab) => tab.items.length > 0) || findingTabs[0]

  const selectedFindingTab =
    findingTabs.find((tab) => tab.id === activeFindingTab) || defaultFindingTab

  const visibleFindings = selectedFindingTab.items

  const spf = checks.spf || {}
  const spfConfig = spf.configuration || {}
  const dkim = checks.dkim || {}
  const dmarc = checks.dmarc || {}

  const spfStatus = spfConfig.status || spf.status
  const spfRecord = spfConfig.record
  const dmarcRecord = dmarc.record

  const dkimNotChecked = dkim.status === 'not_checked'

  const protocolStatuses = [spfStatus, dkim.status, dmarc.status]

  const assessedCount = protocolStatuses.filter(
    (status) => status && status !== 'not_checked',
  ).length

  const passedCount = protocolStatuses.filter((status) =>
    ['pass', 'success', 'valid'].includes(status),
  ).length

  const needsReviewCount = assessedCount - passedCount

  const summaryLine =
    assessedCount === 0
      ? 'No checks could be assessed.'
      : needsReviewCount === 0
        ? 'Every assessed check passed.'
        : `${needsReviewCount} of ${assessedCount} assessed ${
            assessedCount === 1 ? 'check needs' : 'checks need'
          } attention.`

  return (
    <div className="page">
      <header className="site-header">
        <div className="container header-inner">
          <a className="wordmark" href="/" aria-label="Email Audit home">
            <BrandMark />
            <span>Email Audit</span>
          </a>
          <nav aria-label="Primary">
            <a className="nav-link" href={`${API_URL}/docs`} target="_blank" rel="noreferrer">
              API docs
            </a>
          </nav>
        </div>
      </header>

      <main className="container main">
        <section className="hero">
          <p className="eyebrow">SPF · DKIM · DMARC</p>
          <h1>
            Is your domain’s email <em>properly authenticated?</em>
          </h1>
          <p className="lede">
            Enter a domain to inspect its email authentication records. You get
            a plain-English report on what is configured, what is missing, and
            what to fix first.
          </p>

          <form className="audit-form" onSubmit={runAudit} noValidate>
            <div className="field field-domain">
              <label htmlFor="domain">Domain</label>
              <input
                id="domain"
                type="text"
                inputMode="url"
                autoComplete="off"
                autoCapitalize="none"
                spellCheck="false"
                placeholder="example.com"
                value={domain}
                onChange={(e) => setDomain(e.target.value)}
                aria-invalid={Boolean(error)}
                aria-describedby={error ? 'form-error' : undefined}
              />
            </div>

            <div className="field field-selector">
              <label htmlFor="selectors">
                DKIM selector <span>optional</span>
              </label>
              <input
                id="selectors"
                type="text"
                autoComplete="off"
                autoCapitalize="none"
                spellCheck="false"
                placeholder="selector1, google"
                value={selectors}
                onChange={(e) => setSelectors(e.target.value)}
              />
            </div>

            <button className="primary-button" type="submit" disabled={loading}>
              {loading ? 'Auditing…' : 'Run audit'}
              {!loading && (
                <svg width="16" height="16" viewBox="0 0 16 16" fill="none" aria-hidden="true">
                  <path d="M3 8h10M9 4l4 4-4 4" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" />
                </svg>
              )}
            </button>
          </form>

          <p className="form-hint">
            Separate several selectors with commas. DKIM can only be checked
            when you supply a selector.
          </p>

          {error && (
            <div className="error-message" id="form-error" role="alert">
              {error}
            </div>
          )}
        </section>

        {!audit && !loading && <Overview />}

        {loading && (
          <section className="loading-state" role="status" aria-live="polite">
            <span className="spinner" aria-hidden="true" />
            <div>
              <h2>Auditing {domain.trim() || 'your domain'}</h2>
              <p>Looking up DNS records and analysing each protocol.</p>
            </div>
          </section>
        )}

        {audit && !loading && (
          <section className="results" aria-label="Audit results" ref={resultsRef}>
            <div className={`report-head tone-${toneFor(audit.overall_status)}`}>
              <div className="report-title">
                <p className="eyebrow">Audit report</p>
                <h2>{audit.domain}</h2>
                <p className="muted">
                  {audit.root_domain && audit.root_domain !== audit.domain
                    ? `Root domain ${audit.root_domain} · `
                    : ''}
                  {summaryLine}
                </p>
              </div>

              <div className="report-status">
                <span className="mini-label">Overall</span>
                <StatusBadge status={audit.overall_status} />
              </div>
            </div>

            <dl className="stats">
              <div>
                <dt>Assessed</dt>
                <dd>{assessedCount}<span>/3</span></dd>
              </div>
              <div>
                <dt>Passed</dt>
                <dd>{passedCount}</dd>
              </div>
              <div>
                <dt>Need attention</dt>
                <dd>{needsReviewCount}</dd>
              </div>
              <div>
                <dt>Findings</dt>
                <dd>{findings.length}</dd>
              </div>
            </dl>

            <div className="protocol-grid">
              <ProtocolCard
                type="spf"
                name="Sender Policy Framework"
                description="Which servers may send email for this domain."
                status={spfStatus}
                record={spfRecord}
              >
                <p className="empty-note">No SPF record was returned.</p>
              </ProtocolCard>

              <ProtocolCard
                type="dkim"
                name="DomainKeys Identified Mail"
                description="A public key in DNS that verifies message signatures."
                status={dkim.status}
              >
                {dkimNotChecked ? (
                  <>
                    <p className="empty-note">
                      Add a selector above to check DKIM.
                    </p>
                    <SelectorHelp />
                  </>
                ) : (
                  <p className="empty-note">
                    {dkim.selectors_checked?.length || 0} selector
                    {dkim.selectors_checked?.length === 1 ? '' : 's'} checked.
                  </p>
                )}
              </ProtocolCard>

              <ProtocolCard
                type="dmarc"
                name="Domain-based Message Authentication"
                description="What receivers should do when a message fails checks."
                status={dmarc.status}
                record={dmarcRecord}
              >
                <p className="empty-note">No DMARC record was returned.</p>
              </ProtocolCard>
            </div>

            {dkim.selectors_checked?.length > 0 && (
              <section className="panel">
                <header className="panel-head">
                  <div>
                    <h3>DKIM selectors</h3>
                    <p>DNS lookup results for the selectors you supplied.</p>
                  </div>
                </header>

                <ul className="selector-list">
                  {dkim.selectors_checked.map((item) => (
                    <li className="selector-item" key={item.selector}>
                      <div className="selector-main">
                        <strong>{item.selector}</strong>
                        <code>{item.record_name || 'Record name unavailable'}</code>

                        <details className="help-details">
                          <summary>DNS details</summary>
                          {item.error && <p className="selector-error">{item.error}</p>}
                          {item.record && <RecordBlock value={item.record} />}
                          {!item.error && !item.record && (
                            <p>DNS lookup status: {item.status}</p>
                          )}
                        </details>
                      </div>

                      <StatusBadge status={item.status} />
                    </li>
                  ))}
                </ul>
              </section>
            )}

            <section className="panel">
              <header className="panel-head">
                <div>
                  <h3>Findings and recommended actions</h3>
                  <p>
                    Issues found, plus anything the audit could not verify.
                  </p>
                </div>
              </header>

              {findings.length === 0 ? (
                <div className="all-clear">
                  <span className="all-clear-mark" aria-hidden="true">✓</span>
                  <div>
                    <strong>No findings</strong>
                    <p>The checked records raised no issues.</p>
                  </div>
                </div>
              ) : (
                <>
                  <div className="segmented" role="group" aria-label="Filter findings">
                    {findingTabs.map((tab) => (
                      <button
                        key={tab.id}
                        type="button"
                        className={selectedFindingTab.id === tab.id ? 'active' : ''}
                        aria-pressed={selectedFindingTab.id === tab.id}
                        onClick={() => setActiveFindingTab(tab.id)}
                      >
                        {tab.label}
                        <span>{tab.items.length}</span>
                      </button>
                    ))}
                  </div>

                  {visibleFindings.length > 0 ? (
                    <div className="findings-list">
                      {visibleFindings.map((finding, index) => (
                        <FindingCard
                          key={`${finding.code}-${finding.selector || index}`}
                          finding={finding}
                          index={index}
                        />
                      ))}
                    </div>
                  ) : (
                    <div className="all-clear quiet">
                      <div>
                        <strong>Nothing under {selectedFindingTab.label.toLowerCase()}</strong>
                        <p>This audit has no findings in this category.</p>
                      </div>
                    </div>
                  )}
                </>
              )}
            </section>

            <footer className="report-meta">
              <span>
                Audit ID <code>{audit.audit_id}</code>
              </span>
              <span>Generated from live DNS lookups</span>
            </footer>
          </section>
        )}
      </main>

      <footer className="site-footer">
        <div className="container footer-inner">
          <span>Email Audit</span>
          <span>Rule-based DNS analysis. No emails are sent or read.</span>
        </div>
      </footer>
    </div>
  )
}

export default App
