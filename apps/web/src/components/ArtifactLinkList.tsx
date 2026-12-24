'use client';

import { Download, ExternalLink, FileArchive, Image as ImageIcon, Loader2 } from 'lucide-react';
import { useEffect, useRef, useState } from 'react';

import { platformAPI } from '@/lib/api-client';
import type { AttachmentRef } from '@/lib/types';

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

export function ArtifactLinkList({ artifacts }: { artifacts: AttachmentRef[] }) {
  const [loadingId, setLoadingId] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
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
  }, [artifacts]);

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

  return (
    <div className="space-y-2" data-testid="artifact-link-list">
      <div className="flex flex-wrap gap-2">
        {artifacts.map((art, i) => {
          const label =
            (typeof art.filename === 'string' && art.filename.trim()) ||
            (typeof art.name === 'string' && art.name.trim()) ||
            `artifact-${i + 1}`;
          const sizeLabel = formatBytes(art.size_bytes);
          const isImage = typeof art.content_type === 'string' && art.content_type.startsWith('image/');
          const isArchive = art.content_type === 'application/zip' || label.endsWith('.zip');
          const Icon = isImage ? ImageIcon : isArchive ? FileArchive : Download;

          if (typeof art.artifact_id === 'string' && art.artifact_id.trim()) {
            const artId = art.artifact_id.trim();
            const isBusy = loadingId === artId;
            return (
              <button
                key={`${artId}-${i}`}
                type="button"
                disabled={isBusy}
                data-testid={`artifact-download-${artId}`}
                onClick={() => void handleOpenPresigned(artId)}
                className="inline-flex items-center gap-1.5 rounded-lg border border-indigo-500/40 bg-indigo-500/10 px-2.5 py-1 text-xs font-medium text-indigo-200 hover:border-indigo-400 hover:bg-indigo-500/20 disabled:opacity-50"
              >
                {isBusy ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                ) : (
                  <Icon className="h-3.5 w-3.5" />
                )}
                <span>{label}</span>
                {sizeLabel && <span className="text-[10px] text-indigo-300/80">({sizeLabel})</span>}
                <ExternalLink className="h-3 w-3 opacity-80" />
              </button>
            );
          }

          const href = safeExternalUrl(art.url ?? art.path, false);
          if (href) {
            return (
              <a
                key={`${label}-${i}`}
                href={href}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1 text-xs font-medium text-indigo-300 hover:border-indigo-400"
              >
                <Icon className="h-3.5 w-3.5" />
                {label}
                <ExternalLink className="h-3 w-3" />
              </a>
            );
          }

          return (
            <span
              key={`${label}-${i}`}
              className="rounded-lg border border-slate-800 bg-slate-950 px-2.5 py-1 font-mono text-xs text-slate-400"
            >
              {label}
              {art.path ? `: ${art.path}` : ''}
            </span>
          );
        })}
      </div>

      {errorMsg && (
        <div className="rounded-md border border-rose-500/30 bg-rose-500/10 px-2.5 py-1.5 text-[11px] text-rose-200">
          {errorMsg}
        </div>
      )}
    </div>
  );
}
