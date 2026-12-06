// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 JLW Security

import { useEffect, useRef, useState } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { ArrowUpCircle, Download, RefreshCw, TerminalSquare } from 'lucide-react'
import { api } from '../api'
import type { Status, UpdateState } from '../types'
import { useCan } from '../lib/auth'
import { Button, ErrorNote, Modal, StatusBadge, cx } from './ui'
import { t } from '../lib/i18n'

// Hora em que esta página do painel carregou: o aviso "recarregue" só vale
// para atualizações que terminaram depois disso.
const loadedAt = Date.now()

// Abre a janela de atualização de qualquer lugar do painel.
const bus = new EventTarget()
export const openUpdate = () => bus.dispatchEvent(new Event('open'))

/** Versão nova publicada? (consulta do servidor a cada 12 h, via /api/status). */
export function useUpdateInfo() {
  const st = useQuery({ queryKey: ['status'], queryFn: () => api<Status>('/api/status'), refetchInterval: 60_000 })
  return st.data?.update
}

/** Ponto discreto ao lado da versão no rodapé do menu: aparece em todas as telas. */
export function UpdateDot() {
  const u = useUpdateInfo()
  const isAdmin = useCan('admin')
  if (!u?.available) return null
  const label = t('Atualização disponível: {v}', { v: u.latest ?? '' })
  const cls = 'mb-1.5 flex items-center gap-1.5 text-[11px] font-medium text-accent hover:underline underline-offset-2'
  const inner = (
    <>
      <span className="relative flex size-2" aria-hidden>
        <span className="absolute inline-flex size-full animate-ping rounded-full bg-accent opacity-50" />
        <span className="relative inline-flex size-2 rounded-full bg-accent" />
      </span>
      {label}
    </>
  )
  return isAdmin ? (
    <button type="button" className={cls} onClick={openUpdate}>
      {inner}
    </button>
  ) : (
    <a className={cls} href={u.url} target="_blank" rel="noreferrer">
      {inner}
    </a>
  )
}

const stateTone = { idle: 'neutral', running: 'accent', success: 'good', uptodate: 'good', failed: 'critical' } as const
const stateLabel: Record<string, string> = {
  idle: t('Nenhuma atualização feita por aqui'),
  running: t('Atualizando…'),
  success: t('Atualizado'),
  uptodate: t('Já estava na versão mais nova'),
  failed: t('Falhou'),
}

/**
 * Mostra o log como um terminal mostraria: o \r (usado nas barras de
 * progresso do apt/dpkg) volta ao início da linha, então só o último trecho
 * de cada linha fica visível.
 */
export function terminalText(log: string): string {
  return log
    .split('\n')
    .map((line) => {
      const parts = line.split('\r').filter((p) => p !== '')
      return parts.length ? parts[parts.length - 1] : ''
    })
    .join('\n')
}

/** Janela de atualização: versão nova, botão e o terminal com o andamento. */
export function UpdateModal() {
  const qc = useQueryClient()
  const [open, setOpen] = useState(false)
  const [log, setLog] = useState('')
  const [offset, setOffset] = useState(0)
  const [data, setData] = useState<UpdateState | null>(null)
  const [offline, setOffline] = useState(false)
  const [error, setError] = useState<unknown>(null)
  const [busy, setBusy] = useState(false)
  const [confirm, setConfirm] = useState(false)
  const [watching, setWatching] = useState(false)
  const term = useRef<HTMLPreElement>(null)

  useEffect(() => {
    const h = () => setOpen(true)
    bus.addEventListener('open', h)
    return () => bus.removeEventListener('open', h)
  }, [])

  // Lê o estado e o log novo. Durante a atualização o serviço reinicia: os
  // erros de rede viram "reconectando" e a leitura continua.
  const offsetRef = useRef(0)
  offsetRef.current = offset
  const poll = async () => {
    try {
      const d = await api<UpdateState>(`/api/update?offset=${offsetRef.current}`)
      setOffline(false)
      setData(d)
      if (d.reset) {
        setLog(d.log)
      } else if (d.log) {
        setLog((l) => l + d.log)
      }
      setOffset(d.offset)
      return d
    } catch (e) {
      setOffline(true)
      return null
    }
  }

  useEffect(() => {
    if (!open) return
    setLog('')
    setOffset(0)
    offsetRef.current = 0
    setError(null)
    setConfirm(false)
    void poll()
  }, [open])

  const running = data?.job.state === 'running' || !!data?.pending_since
  useEffect(() => {
    if (!open || !(running || watching)) return
    const id = setInterval(async () => {
      const d = await poll()
      if (d && d.job.state !== 'running' && !d.pending_since && watching) {
        setWatching(false)
        qc.invalidateQueries({ queryKey: ['status'] })
      }
    }, 1000)
    return () => clearInterval(id)
  }, [open, running, watching])

  useEffect(() => {
    term.current?.scrollTo({ top: term.current.scrollHeight })
  }, [log, offline])

  const start = async () => {
    setBusy(true)
    setError(null)
    try {
      await api('/api/update/start', { method: 'POST' })
      setConfirm(false)
      setWatching(true)
      await poll()
    } catch (e) {
      setError(e)
    } finally {
      setBusy(false)
    }
  }
  const check = async () => {
    setBusy(true)
    setError(null)
    try {
      await api('/api/update/check', { method: 'POST' })
      qc.invalidateQueries({ queryKey: ['status'] })
      await poll()
    } catch (e) {
      setError(e)
    } finally {
      setBusy(false)
    }
  }

  const info = data?.info
  const job = data?.job
  const waitingExecutor = !!data?.pending_since && job?.state !== 'running' && Date.now() - new Date(data.pending_since).getTime() > 15_000
  const done = job?.state === 'success' && !running && !!job.finished && new Date(job.finished).getTime() > loadedAt
  return (
    <Modal
      open={open}
      onClose={() => setOpen(false)}
      wide
      title={
        <span className="flex items-center gap-2">
          <ArrowUpCircle className="size-4 text-accent" aria-hidden />
          {t('Atualizar o HeimdallDNS')}
        </span>
      }
    >
      <div className="space-y-4">
        <ErrorNote error={error} />
        {data && (
          <div className="flex flex-wrap items-center gap-x-6 gap-y-2 text-sm">
            <span>
              <span className="text-muted">{t('Em uso')}:</span> <strong className="font-mono">{info?.current}</strong>
            </span>
            <span>
              <span className="text-muted">{t('Publicada')}:</span>{' '}
              <strong className="font-mono">{info?.latest ?? '—'}</strong>
              {info?.url && (
                <a className="ml-2 text-xs text-accent hover:underline" href={info.url} target="_blank" rel="noreferrer">
                  {t('notas da versão')}
                </a>
              )}
            </span>
            {job && (
              <StatusBadge tone={stateTone[job.state as keyof typeof stateTone] ?? 'neutral'}>
                {stateLabel[job.state] ?? job.state}
                {job.state === 'success' && job.to ? ` (${job.to})` : ''}
              </StatusBadge>
            )}
          </div>
        )}

        {data && !data.supported && (
          <p className="rounded-lg border border-line bg-surface-2 px-3 py-2 text-xs text-ink-2">
            {t('Esta instalação não atualiza pelo painel')}: {data.reason}
          </p>
        )}

        {data?.supported && !running && !done && (
          <div className="flex flex-wrap items-center gap-2">
            {info?.available ? (
              confirm ? (
                <>
                  <span className="text-xs text-ink-2">
                    {t('O DNS da rede fica fora por alguns segundos enquanto o serviço reinicia. Continuar?')}
                  </span>
                  <Button variant="primary" loading={busy} icon={<Download className="size-4" />} onClick={start}>
                    {t('Sim, atualizar para {v}', { v: info.latest ?? '' })}
                  </Button>
                  <Button variant="ghost" onClick={() => setConfirm(false)}>
                    {t('Cancelar')}
                  </Button>
                </>
              ) : (
                <Button variant="primary" icon={<Download className="size-4" />} onClick={() => setConfirm(true)}>
                  {t('Atualizar agora')}
                </Button>
              )
            ) : (
              <span className="text-xs text-ink-2">{t('Esta já é a versão mais nova publicada.')}</span>
            )}
            <Button variant="ghost" size="sm" loading={busy && !confirm} icon={<RefreshCw className="size-3.5" />} onClick={check}>
              {t('Verificar agora')}
            </Button>
          </div>
        )}

        {done && (
          <div className="flex flex-wrap items-center gap-3 rounded-lg border border-good/40 bg-good/10 px-3 py-2 text-sm">
            {t('Versão {v} instalada. Recarregue o painel para usar a interface nova.', { v: job?.to ?? '' })}
            <Button size="sm" variant="primary" onClick={() => location.reload()}>
              {t('Recarregar o painel')}
            </Button>
          </div>
        )}

        <div>
          <p className="mb-1.5 flex items-center gap-1.5 text-xs font-semibold text-ink">
            <TerminalSquare className="size-3.5 text-accent" aria-hidden />
            {t('Andamento')}
            {running && <span className="font-normal text-muted">· {t('atualiza sozinho')}</span>}
          </p>
          <pre
            ref={term}
            role="log"
            aria-live="polite"
            className={cx(
              'h-72 overflow-y-auto rounded-lg border border-line bg-[#05080d] p-3 font-mono text-[11.5px] leading-relaxed whitespace-pre-wrap text-[#9fe7c4]',
            )}
          >
            {terminalText(log) || (running ? '' : t('(sem registro de atualização)'))}
            {data?.pending_since && job?.state !== 'running' && (
              <span className="text-[#f2d17c]">
                {'\n'}
                {waitingExecutor
                  ? t('O executor não respondeu ainda. Confira no servidor: systemctl status heimdalldns-update.path')
                  : t('Pedido enviado; aguardando o executor (systemd)…')}
              </span>
            )}
            {offline && (
              <span className="text-[#f2d17c]">
                {'\n'}
                {t('Sem resposta do painel: o serviço está reiniciando. Reconectando…')}
              </span>
            )}
            {running && <span className="animate-pulse">{'\n'}▍</span>}
          </pre>
          <p className="mt-1.5 text-[11px] text-muted">
            {t('Quem instala é a unidade heimdalldns-update (root): ela busca a última versão no GitHub do projeto, confere a assinatura Sigstore do workflow de release e o SHA-256, e só aceita versão mais nova que a instalada.')}
          </p>
        </div>
      </div>
    </Modal>
  )
}
