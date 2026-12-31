'use client';

import {
  Check,
  ChevronDown,
  ChevronRight,
  Copy,
  Download,
  ExternalLink,
  FileArchive,
  FileText,
  Image as ImageIcon,
  Loader2,
  Maximize2,
  X,
} from 'lucide-react';
import { useEffect, useMemo, useRef, useState } from 'react';

import { Button } from '@/components/ui';
import { platformAPI } from '@/lib/api-client';
import type { ArtifactContentResponse, AttachmentRef } from '@/lib/types';

function isLoopbackHostname(hostname: string): boolean {
  const normalized = hostname.trim().toLowerCase().replace(/^\[|\]$/g, '');
  return normalized === 'localhost' || normalized === '127.0.0.1' || normalized === '::1';
}

function safeExternalUrl(raw: unknown, allowLocalLoopbackHttp = false): string | null {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  try {
    const parsed = new URL(trimmed);
    if (!parsed.host || parsed.username || parsed.password) {
      return null;
    }
    if (parsed.protocol === 'https:') {
      return parsed.toString();
    }
    if (allowLocalLoopbackHttp && parsed.protocol === 'http:' && isLoopbackHostname(parsed.hostname)) {
      return parsed.toString();
    }
    return null;
  } catch {
    return null;
  }
}

function formatBytes(size?: number): string {
  if (!size || size <= 0) return '';
  if (size < 1024) return `${size} B`;
  if (size < 1024 * 1024) return `${(size / 1024).toFixed(1)} KB`;
  return `${(size / (1024 * 1024)).toFixed(1)} MB`;
}

function artifactLabel(art: AttachmentRef, idx: number): string {
  return (
    (typeof art.filename === 'string' && art.filename.trim()) ||
    (typeof art.name === 'string' && art.name.trim()) ||
    `artifact-${idx + 1}`
  );
}

function isImageArtifact(art: AttachmentRef, label: string): boolean {
  const ct = (art.content_type ?? '').toLowerCase();
  if (ct === 'image/png' || ct === 'image/jpeg' || ct === 'image/webp') return true;
  return /\.(png|jpe?g|webp)$/i.test(label);
}

function isTextPreviewArtifact(art: AttachmentRef, label: string): boolean {
  const ct = (art.content_type ?? '').toLowerCase();
  if (ct === 'text/markdown' || ct === 'text/plain' || ct === 'application/json') return true;
  return /\.(md|txt|json)$/i.test(label);
}

function isTraceArchive(art: AttachmentRef, label: string): boolean {
  const ct = (art.content_type ?? '').toLowerCase();
  return ct === 'application/zip' || /\.zip$/i.test(label);
}

function InlineScreenshotCard({
  art,
  label,
  onOpenLightbox,
  onDownload,
  downloading,
}: {
  art: AttachmentRef;
  label: string;
  onOpenLightbox: (src: string, label: string) => void;
  onDownload: () => void;
  downloading: boolean;
}) {
  const artId = typeof art.artifact_id === 'string' ? art.artifact_id.trim() : '';
  const directUrl = useMemo(() => safeExternalUrl(art.url ?? art.path, false), [art.url, art.path]);
  const [resolvedUrl, setResolvedUrl] = useState<string | null>(directUrl);
  const [loading, setLoading] = useState<boolean>(Boolean(artId && !directUrl));
  const [imgError, setImgError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    if (!artId) {
      setResolvedUrl(directUrl);
      setLoading(false);
      return;
    }
    setLoading(true);
    setImgError(null);
    void platformAPI
      .getArtifactDownloadURL(artId)
      .then((resp) => {
        if (!active) return;
        const isLocalDev =
          typeof window !== 'undefined' && isLoopbackHostname(window.location.hostname);
        const safe = safeExternalUrl(resp.download?.url, isLocalDev);
        if (!safe) {
          setImgError('Invalid screenshot download URL.');
          return;
        }
        setResolvedUrl(safe);
      })
      .catch((err) => {
        if (!active) return;
        setImgError(err instanceof Error ? err.message : 'Unable to load screenshot preview');
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [artId, directUrl]);

  return (
    <div
      data-testid={artId ? `inline-screenshot-${artId}` : 'inline-screenshot'}
      className="overflow-hidden rounded-lg border border-hairline bg-surface-subtle/50"
    >
      <div className="flex items-center justify-between gap-2 border-b border-hairline bg-surface px-3 py-2 text-xs">
        <div className="flex min-w-0 items-center gap-1.5 font-medium text-ink">
          <ImageIcon className="h-3.5 w-3.5 shrink-0 text-ink-muted" />
          <span className="truncate">{label}</span>
          {art.size_bytes ? (
            <span className="shrink-0 text-[10px] text-ink-faint tabular-nums">
              ({formatBytes(art.size_bytes)})
            </span>
          ) : null}
        </div>
        <div className="flex shrink-0 items-center gap-1">
          {resolvedUrl && !imgError && (
            <button
              type="button"
              aria-label={`Zoom screenshot ${label}`}
              onClick={() => onOpenLightbox(resolvedUrl, label)}
              className="inline-flex items-center gap-1 rounded px-2 py-0.5 text-[11px] font-medium text-ink-secondary hover:bg-surface-hover hover:text-ink"
            >
              <Maximize2 className="h-3 w-3" />
              Zoom
            </button>
          )}
          <button
            type="button"
            disabled={downloading}
            data-testid={artId ? `artifact-download-${artId}` : undefined}
            onClick={onDownload}
            className="inline-flex items-center gap-1 rounded px-2 py-0.5 text-[11px] font-medium text-brand hover:bg-brand-subtle disabled:opacity-50"
          >
            {downloading ? (
              <Loader2 className="h-3 w-3 animate-spin" />
            ) : (
              <ExternalLink className="h-3 w-3" />
            )}
            Open
          </button>
        </div>
      </div>

      <div className="p-2.5">
        {loading ? (
          <div className="flex h-36 items-center justify-center gap-2 text-xs text-ink-muted">
            <Loader2 className="h-4 w-4 animate-spin" />
            Loading failure screenshot...
          </div>
        ) : imgError || !resolvedUrl ? (
          <div className="flex h-24 items-center justify-center text-xs text-ink-muted">
            {imgError ?? 'Screenshot preview unavailable — use Open to fetch directly.'}
          </div>
        ) : (
          <button
            type="button"
            onClick={() => onOpenLightbox(resolvedUrl, label)}
            className="group relative block w-full overflow-hidden rounded-md border border-hairline bg-canvas text-left"
          >
            {/* eslint-disable-next-line @next/next/no-img-element */}
            <img
              src={resolvedUrl}
              alt={`Playwright failure screenshot: ${label}`}
              loading="lazy"
              onError={() => setImgError('Screenshot image could not be decoded or fetched.')}
              className="max-h-64 w-full object-contain transition-transform group-hover:scale-[1.01]"
            />
          </button>
        )}
      </div>
    </div>
  );
}

function InlineTextArtifactViewer({
  art,
  label,
  defaultExpanded,
  onDownload,
  downloading,
}: {
  art: AttachmentRef;
  label: string;
  defaultExpanded: boolean;
  onDownload: () => void;
  downloading: boolean;
}) {
  const artId = typeof art.artifact_id === 'string' ? art.artifact_id.trim() : '';
  const [expanded, setExpanded] = useState<boolean>(defaultExpanded);
  const [preview, setPreview] = useState<ArtifactContentResponse | null>(null);
  const [loading, setLoading] = useState<boolean>(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [copied, setCopied] = useState<boolean>(false);

  useEffect(() => {
    if (!expanded || !artId || preview) return;
    const controller = new AbortController();
    setLoading(true);
    setErrorMsg(null);
    void platformAPI
      .getArtifactContent(artId, controller.signal)
      .then((res) => {
        if (!controller.signal.aborted) {
          setPreview(res);
        }
      })
      .catch((err) => {
        if (!controller.signal.aborted) {
          setErrorMsg(err instanceof Error ? err.message : 'Failed to load inline preview');
        }
      })
      .finally(() => {
        if (!controller.signal.aborted) {
          setLoading(false);
        }
      });
    return () => controller.abort();
  }, [expanded, artId, preview]);

  const handleCopy = async () => {
    if (!preview?.content) return;
    try {
      await navigator.clipboard.writeText(preview.content);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch {
      // ignore headless clipboard denials
    }
  };

  return (
    <div
      data-testid={artId ? `inline-text-artifact-${artId}` : 'inline-text-artifact'}
      className="overflow-hidden rounded-lg border border-hairline bg-surface"
    >
      <div className="flex flex-wrap items-center justify-between gap-2 px-3 py-2 text-xs">
        <button
          type="button"
          onClick={() => setExpanded((v) => !v)}
          aria-expanded={expanded}
          className="flex min-w-0 flex-1 items-center gap-1.5 text-left font-medium text-ink hover:text-brand"
        >
          {expanded ? (
            <ChevronDown className="h-3.5 w-3.5 shrink-0 text-ink-muted" />
          ) : (
            <ChevronRight className="h-3.5 w-3.5 shrink-0 text-ink-muted" />
          )}
          <FileText className="h-3.5 w-3.5 shrink-0 text-ink-muted" />
          <span className="truncate font-mono text-[11.5px]">{label}</span>
          {label.toLowerCase().includes('error-context') && (
            <span className="rounded bg-brand-subtle px-1.5 py-0.5 text-[10px] font-semibold text-brand-ink">
              DOM / ARIA Snapshot
            </span>
          )}
          {art.size_bytes ? (
            <span className="shrink-0 text-[10px] text-ink-faint tabular-nums">
              ({formatBytes(art.size_bytes)})
            </span>
          ) : null}
        </button>

        <div className="flex shrink-0 items-center gap-1">
          {preview?.content && (
            <button
              type="button"
              onClick={() => void handleCopy()}
              className="inline-flex items-center gap-1 rounded px-2 py-0.5 text-[11px] font-medium text-ink-secondary hover:bg-surface-hover hover:text-ink"
            >
              {copied ? <Check className="h-3 w-3" /> : <Copy className="h-3 w-3" />}
              {copied ? 'Copied' : 'Copy'}
            </button>
          )}
          <button
            type="button"
            disabled={downloading}
            data-testid={artId ? `artifact-download-${artId}` : undefined}
            onClick={onDownload}
            className="inline-flex items-center gap-1 rounded px-2 py-0.5 text-[11px] font-medium text-brand hover:bg-brand-subtle disabled:opacity-50"
          >
            {downloading ? (
              <Loader2 className="h-3 w-3 animate-spin" />
            ) : (
              <Download className="h-3 w-3" />
            )}
            Download
          </button>
        </div>
      </div>

      {expanded && (
        <div className="border-t border-hairline bg-surface-subtle/60 p-3">
          {!artId ? (
            <p className="text-xs text-ink-muted">
              Inline preview is available for platform-stored artifacts; use Download to view.
            </p>
          ) : loading ? (
            <div className="flex items-center gap-2 py-4 text-xs text-ink-muted">
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
              Fetching {label}...
            </div>
          ) : errorMsg ? (
            <div className="rounded-md border border-[var(--status-regression-border)] bg-[var(--status-regression-bg)] px-2.5 py-2 text-xs text-[var(--status-regression-ink)]">
              {errorMsg}
            </div>
          ) : preview ? (
            <div className="space-y-2">
              {preview.truncated && (
                <div className="rounded-md border border-[var(--status-drift-border)] bg-[var(--status-drift-bg)] px-2.5 py-1.5 text-[11px] text-[var(--status-drift-ink)]">
                  Preview capped at 128 KiB ({formatBytes(preview.size_bytes)} total). Click Download
                  for the full file.
                </div>
              )}
              <pre
                data-testid="inline-text-artifact-body"
                className="max-h-72 overflow-auto whitespace-pre-wrap break-words rounded-md border border-hairline bg-surface p-3 font-mono text-[11px] leading-relaxed text-ink"
              >
                {preview.content || '(empty file)'}
              </pre>
            </div>
          ) : null}
        </div>
      )}
    </div>
  );
}

export function ArtifactLinkList({
  artifacts,
  inlinePreview = true,
  autoExpandErrorContext = false,
}: {
  artifacts: AttachmentRef[];
  inlinePreview?: boolean;
  autoExpandErrorContext?: boolean;
}) {
  const [loadingId, setLoadingId] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [lightbox, setLightbox] = useState<{ src: string; label: string } | null>(null);
  const dialogRef = useRef<HTMLDialogElement | null>(null);
  const mountedRef = useRef(true);
  const requestSeqRef = useRef(0);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      requestSeqRef.current += 1;
    };
  }, []);

  useEffect(() => {
    requestSeqRef.current += 1;
    setLoadingId(null);
    setErrorMsg(null);
    setLightbox(null);
  }, [artifacts]);

  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;
    if (lightbox) {
      if (!dialog.open) dialog.showModal();
    } else if (dialog.open) {
      dialog.close();
    }
  }, [lightbox]);

  if (!artifacts || artifacts.length === 0) {
    return null;
  }

  const handleOpenPresigned = async (artifactId: string) => {
    const reqSeq = ++requestSeqRef.current;
    setLoadingId(artifactId);
    setErrorMsg(null);
    try {
      const resp = await platformAPI.getArtifactDownloadURL(artifactId);
      if (!mountedRef.current || requestSeqRef.current !== reqSeq) {
        return;
      }
      const isLocalDev =
        typeof window !== 'undefined' && isLoopbackHostname(window.location.hostname);
      const safeUrl = safeExternalUrl(resp.download?.url, isLocalDev);
      if (!safeUrl) {
        setErrorMsg('Received invalid or insecure artifact download URL.');
        return;
      }
      window.open(safeUrl, '_blank', 'noopener,noreferrer');
    } catch (err) {
      if (!mountedRef.current || requestSeqRef.current !== reqSeq) {
        return;
      }
      setErrorMsg(err instanceof Error ? err.message : 'Failed to fetch artifact download URL');
    } finally {
      if (mountedRef.current && requestSeqRef.current === reqSeq) {
        setLoadingId((cur) => (cur === artifactId ? null : cur));
      }
    }
  };

  const images: Array<{ art: AttachmentRef; idx: number; label: string }> = [];
  const texts: Array<{ art: AttachmentRef; idx: number; label: string }> = [];
  const traces: Array<{ art: AttachmentRef; idx: number; label: string }> = [];
  const others: Array<{ art: AttachmentRef; idx: number; label: string }> = [];

  artifacts.forEach((art, idx) => {
    const label = artifactLabel(art, idx);
    const hasUsableImageSource =
      Boolean(typeof art.artifact_id === 'string' && art.artifact_id.trim()) ||
      Boolean(safeExternalUrl(art.url ?? art.path, false));
    if (inlinePreview && isImageArtifact(art, label) && hasUsableImageSource) {
      images.push({ art, idx, label });
    } else if (inlinePreview && isTextPreviewArtifact(art, label) && art.artifact_id) {
      texts.push({ art, idx, label });
    } else if (isTraceArchive(art, label)) {
      traces.push({ art, idx, label });
    } else {
      others.push({ art, idx, label });
    }
  });

  const renderDownloadChip = (art: AttachmentRef, idx: number, label: string) => {
    const sizeLabel = formatBytes(art.size_bytes);
    const isArchive = isTraceArchive(art, label);
    const Icon = isArchive ? FileArchive : Download;

    if (typeof art.artifact_id === 'string' && art.artifact_id.trim()) {
      const artId = art.artifact_id.trim();
      const isBusy = loadingId === artId;
      return (
        <Button
          key={`${artId}-${idx}`}
          variant={isArchive ? 'brand' : 'secondary'}
          size="xs"
          disabled={isBusy}
          data-testid={`artifact-download-${artId}`}
          onClick={() => void handleOpenPresigned(artId)}
        >
          {isBusy ? (
            <Loader2 className="h-3.5 w-3.5 animate-spin" />
          ) : (
            <Icon className="h-3.5 w-3.5" />
          )}
          <span>{isArchive ? `Download ${label}` : label}</span>
          {sizeLabel && <span className="text-[10px] opacity-80">({sizeLabel})</span>}
        </Button>
      );
    }

    const href = safeExternalUrl(art.url ?? art.path, false);
    if (href) {
      return (
        <a
          key={`${label}-${idx}`}
          href={href}
          target="_blank"
          rel="noopener noreferrer"
          className="inline-flex h-7 items-center gap-1.5 rounded-md border border-hairline bg-surface px-2.5 text-xs font-medium text-brand hover:border-brand-border hover:bg-brand-subtle"
        >
          <Icon className="h-3.5 w-3.5" />
          {label}
          <ExternalLink className="h-3 w-3" />
        </a>
      );
    }

    return (
      <span
        key={`${label}-${idx}`}
        className="inline-flex h-7 items-center rounded-md border border-hairline bg-surface-subtle px-2.5 font-mono text-[11px] text-ink-muted"
      >
        {label}
        {art.path ? `: ${art.path}` : ''}
      </span>
    );
  };

  return (
    <div className="space-y-3" data-testid="artifact-link-list">
      {/* Inline Screenshots */}
      {images.length > 0 && (
        <div className={`grid gap-3 ${images.length > 1 ? 'sm:grid-cols-2' : 'grid-cols-1'}`}>
          {images.map(({ art, idx, label }) => {
            const artId = typeof art.artifact_id === 'string' ? art.artifact_id.trim() : '';
            const directHref = safeExternalUrl(art.url ?? art.path, false);
            return (
              <InlineScreenshotCard
                key={`${artId || label}-${idx}`}
                art={art}
                label={label}
                downloading={Boolean(artId && loadingId === artId)}
                onOpenLightbox={(src, title) => setLightbox({ src, label: title })}
                onDownload={() => {
                  if (artId) {
                    void handleOpenPresigned(artId);
                  } else if (directHref) {
                    window.open(directHref, '_blank', 'noopener,noreferrer');
                  }
                }}
              />
            );
          })}
        </div>
      )}

      {/* Inline error-context.md / text / JSON previews */}
      {texts.length > 0 && (
        <div className="space-y-2">
          {texts.map(({ art, idx, label }) => {
            const artId = typeof art.artifact_id === 'string' ? art.artifact_id.trim() : '';
            return (
              <InlineTextArtifactViewer
                key={`${artId}-${idx}`}
                art={art}
                label={label}
                defaultExpanded={
                  autoExpandErrorContext && label.toLowerCase().includes('error-context')
                }
                downloading={loadingId === artId}
                onDownload={() => void handleOpenPresigned(artId)}
              />
            );
          })}
        </div>
      )}

      {/* Trace archives + Playwright Trace Viewer helper + other downloads */}
      {(traces.length > 0 || others.length > 0) && (
        <div className="flex flex-wrap items-center gap-2">
          {traces.map(({ art, idx, label }) => renderDownloadChip(art, idx, label))}
          {traces.length > 0 && (
            <a
              href="https://trace.playwright.dev"
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex h-7 items-center gap-1.5 rounded-md border border-hairline bg-surface px-2.5 text-xs font-medium text-ink-secondary hover:bg-surface-hover hover:text-ink"
              title="Download trace.zip above, then drop it into Playwright Trace Viewer or run npx playwright show-trace trace.zip"
            >
              Open Playwright Trace Viewer
              <ExternalLink className="h-3 w-3" />
            </a>
          )}
          {others.map(({ art, idx, label }) => renderDownloadChip(art, idx, label))}
        </div>
      )}

      {errorMsg && (
        <div className="rounded-md border border-[var(--status-regression-border)] bg-[var(--status-regression-bg)] px-2.5 py-1.5 text-xs text-[var(--status-regression-ink)]">
          {errorMsg}
        </div>
      )}

      {/* Lightbox Zoom Dialog */}
      <dialog
        ref={dialogRef}
        aria-label={lightbox ? `Zoomed screenshot: ${lightbox.label}` : 'Screenshot preview'}
        onCancel={(e) => {
          e.preventDefault();
          setLightbox(null);
        }}
        onClick={(e) => {
          if (e.target === dialogRef.current) {
            setLightbox(null);
          }
        }}
        className="m-auto max-h-[92vh] max-w-[92vw] overflow-hidden rounded-xl border border-hairline bg-elevated p-0 text-ink shadow-[var(--shadow-overlay)] backdrop:bg-[var(--bg-scrim)] backdrop:backdrop-blur-xs"
      >
        {lightbox && (
          <div className="flex flex-col">
            <div className="flex items-center justify-between gap-4 border-b border-hairline px-4 py-3">
              <div className="flex items-center gap-2 text-xs font-semibold text-ink">
                <ImageIcon className="h-4 w-4 text-ink-muted" />
                <span>{lightbox.label}</span>
              </div>
              <button
                type="button"
                aria-label="Close zoomed screenshot"
                onClick={() => setLightbox(null)}
                className="rounded-md p-1 text-ink-muted hover:bg-surface-hover hover:text-ink"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <div className="overflow-auto bg-canvas p-4">
              {/* eslint-disable-next-line @next/next/no-img-element */}
              <img
                src={lightbox.src}
                alt={`Zoomed failure screenshot: ${lightbox.label}`}
                className="max-h-[80vh] max-w-[86vw] object-contain"
              />
            </div>
          </div>
        )}
      </dialog>
    </div>
  );
}
