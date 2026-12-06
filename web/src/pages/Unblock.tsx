// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 JLW Security

import { useEffect, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Check, ExternalLink, Globe2, MessageSquareText, MonitorSmartphone, X } from 'lucide-react'
import { api } from '../api'
import { useCan } from '../lib/auth'
import { ago, fmtDateTime } from '../lib/format'
import { t } from '../lib/i18n'
import { Button, Card, Empty, ErrorNote, LabeledSwitch, Segmented, StatusBadge, Textarea } from '../components/ui'

type BlockPageSettings = { enabled: boolean; redirect_http: boolean; message: string }
type BlockPageState = {
  available: boolean
  settings?: BlockPageSettings
  listening?: boolean
  address?: string
  error?: string
  redirect_active?: boolean
}
type UnblockRequest = {
  id: number
  created: string
  client_id: string
  client_ip: string
  client_name: string
  domain: string
  reason: string
  note: string
  status: 'pending' | 'approved' | 'denied'
  scope?: 'client' | 'all'
  decided?: string
  decided_by?: string
}
type UnblockList = { requests: UnblockRequest[]; pending: number }

/** Quantos pedidos esperam decisão (selo no menu). */
export function useUnblockPending() {
  const q = useQuery({
    queryKey: ['unblock', 'pending'],
    queryFn: () => api<UnblockList>('/api/unblock-requests?status=pending&limit=1'),
    refetchInterval: 30_000,
  })
  return q.data?.pending ?? 0
}

/** Endereço da página para os aparelhos (o mesmo host do painel, porta da página). */
function pageURL(address?: string) {
  const port = address?.match(/:(\d+)$/)?.[1]
  const host = location.hostname.includes(':') ? `[${location.hostname}]` : location.hostname
  return `http://${host}${port && port !== '80' ? `:${port}` : ''}/`
}

export function UnblockPage() {
  return (
    <div className="space-y-5">
      <Requests />
      <BlockPageCard />
    </div>
  )
}

function Requests() {
  const qc = useQueryClient()
  const canDecide = useCan('operator')
  const [view, setView] = useState<'pending' | 'all'>('pending')
  const q = useQuery({
    queryKey: ['unblock', view],
    queryFn: () => api<UnblockList>(`/api/unblock-requests${view === 'pending' ? '?status=pending' : '?limit=200'}`),
    refetchInterval: 15_000,
  })
  const decide = useMutation({
    mutationFn: ({ id, action, scope }: { id: number; action: 'approve' | 'deny'; scope?: 'client' | 'all' }) =>
      api<UnblockRequest>(`/api/unblock-requests/${id}/${action}`, { method: 'POST', body: scope ? { scope } : undefined }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['unblock'] }),
  })
  const reqs = q.data?.requests ?? []
  return (
    <Card
      title={t('Pedidos de liberação')}
      subtitle={t('Feitos pelos aparelhos na página “Por que fui bloqueado?”. A liberação vale em segundos.')}
      actions={
        <Segmented
          label={t('Mostrar')}
          value={view}
          onChange={setView}
          options={[
            { value: 'pending', label: t('Aguardando ({n})', { n: q.data?.pending ?? 0 }) },
            { value: 'all', label: t('Todos') },
          ]}
        />
      }
    >
      <ErrorNote error={q.error || decide.error} />
      {q.data && reqs.length === 0 && (
        <Empty>{view === 'pending' ? t('Nenhum pedido aguardando.') : t('Nenhum pedido ainda.')}</Empty>
      )}
      <ul className="divide-y divide-line">
        {reqs.map((r) => (
          <li key={r.id} className="flex flex-wrap items-start justify-between gap-3 py-3">
            <div className="min-w-0 space-y-1">
              <p className="font-mono text-sm break-all text-ink">{r.domain}</p>
              <p className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-ink-2">
                <span className="flex items-center gap-1">
                  <MonitorSmartphone className="size-3.5 text-muted" aria-hidden />
                  {r.client_name || r.client_ip} <span className="text-muted">({r.client_ip})</span>
                </span>
                <span className="text-muted" title={fmtDateTime(r.created)}>
                  {ago(r.created)}
                </span>
                {r.reason && <span className="text-muted">· {r.reason}</span>}
              </p>
              {r.note && (
                <p className="flex items-start gap-1.5 text-xs text-ink">
                  <MessageSquareText className="mt-0.5 size-3.5 shrink-0 text-accent" aria-hidden />
                  <span className="break-words">“{r.note}”</span>
                </p>
              )}
              {r.status !== 'pending' && (
                <p className="text-[11px] text-muted">
                  {r.status === 'approved'
                    ? r.scope === 'all'
                      ? t('Liberado para todos por {who}', { who: r.decided_by ?? '' })
                      : t('Liberado só para este aparelho por {who}', { who: r.decided_by ?? '' })
                    : t('Recusado por {who}', { who: r.decided_by ?? '' })}
                  {r.decided && ` · ${fmtDateTime(r.decided)}`}
                </p>
              )}
            </div>
            {r.status === 'pending' ? (
              canDecide && (
                <div className="flex flex-wrap gap-2">
                  <Button
                    size="sm"
                    variant="primary"
                    icon={<Check className="size-3.5" />}
                    disabled={!r.client_id}
                    title={r.client_id ? undefined : t('Aparelho desconhecido: libere para todos')}
                    loading={decide.isPending && decide.variables?.id === r.id && decide.variables.scope === 'client'}
                    onClick={() => decide.mutate({ id: r.id, action: 'approve', scope: 'client' })}
                  >
                    {t('Liberar para este aparelho')}
                  </Button>
                  <Button
                    size="sm"
                    icon={<Globe2 className="size-3.5" />}
                    loading={decide.isPending && decide.variables?.id === r.id && decide.variables.scope === 'all'}
                    onClick={() => decide.mutate({ id: r.id, action: 'approve', scope: 'all' })}
                  >
                    {t('Liberar para todos')}
                  </Button>
                  <Button
                    size="sm"
                    variant="ghost"
                    icon={<X className="size-3.5" />}
                    loading={decide.isPending && decide.variables?.id === r.id && decide.variables.action === 'deny'}
                    onClick={() => decide.mutate({ id: r.id, action: 'deny' })}
                  >
                    {t('Recusar')}
                  </Button>
                </div>
              )
            ) : (
              <StatusBadge tone={r.status === 'approved' ? 'good' : 'neutral'}>
                {r.status === 'approved' ? t('Liberado') : t('Recusado')}
              </StatusBadge>
            )}
          </li>
        ))}
      </ul>
      <p className="mt-2 text-[11px] text-muted">
        {t('Para ser avisado de cada pedido, marque “Pedidos de liberação” num canal em Notificações. Liberações para um aparelho ficam nas regras dele; para todos, nas regras globais (Listas e regras).')}
      </p>
    </Card>
  )
}

function BlockPageCard() {
  const qc = useQueryClient()
  const isAdmin = useCan('admin')
  const q = useQuery({ queryKey: ['blockpage'], queryFn: () => api<BlockPageState>('/api/blockpage') })
  const [msg, setMsg] = useState('')
  const saved = q.data?.settings?.message ?? ''
  useEffect(() => setMsg(saved), [saved])
  const save = useMutation({
    mutationFn: (s: BlockPageSettings) => api<BlockPageState>('/api/blockpage', { method: 'PUT', body: s }),
    onSuccess: (d) => qc.setQueryData(['blockpage'], d),
  })
  const d = q.data
  const s = d?.settings
  const set = (patch: Partial<BlockPageSettings>) => s && save.mutate({ ...s, ...patch })
  const url = pageURL(d?.address)
  return (
    <Card
      title={t('Página “Por que fui bloqueado?”')}
      subtitle={t('Qualquer aparelho da rede abre, sem login, e vê os próprios bloqueios, o motivo de cada um e um botão para pedir liberação.')}
      actions={
        d?.listening && s?.enabled ? (
          <a href={url} target="_blank" rel="noreferrer" className="flex items-center gap-1 text-xs text-accent hover:underline">
            {url} <ExternalLink className="size-3" aria-hidden />
          </a>
        ) : undefined
      }
    >
      <ErrorNote error={q.error || save.error} />
      {d && !d.available && (
        <p className="text-xs text-ink-2">{t('Desligada no arquivo de configuração (block_page.listen vazio).')}</p>
      )}
      {d?.available && s && (
        <div className="grid gap-6 lg:grid-cols-2">
          <div className="space-y-4">
            <div className="flex flex-wrap items-center gap-2 text-xs">
              {d.listening ? (
                <StatusBadge tone="good">{t('No ar em {addr}', { addr: d.address ?? '' })}</StatusBadge>
              ) : (
                <StatusBadge tone="critical">{t('Fora do ar')}</StatusBadge>
              )}
              {d.error && !d.listening && <span className="text-critical">{d.error}</span>}
            </div>
            <div className="space-y-1">
              <LabeledSwitch checked={s.enabled} disabled={!isAdmin} onChange={(v) => set({ enabled: v })} label={t('Página e pedidos de liberação')} />
              <p className="pl-11.5 text-[11px] text-muted">
                {t('Só responde aos aparelhos das redes que podem usar o DNS. Cada aparelho vê apenas os bloqueios dele; até 5 pedidos por hora.')}
              </p>
            </div>
            <div className="space-y-1">
              <LabeledSwitch
                checked={s.redirect_http}
                disabled={!isAdmin || !s.enabled}
                onChange={(v) => set({ redirect_http: v })}
                label={t('Mostrar a página ao abrir um site http bloqueado')}
              />
              <p className="pl-11.5 text-[11px] text-muted">
                {t('O bloqueio passa a responder com o IP deste servidor em vez de 0.0.0.0. Sites http abrem a página direto; sites https continuam com o erro do navegador (ele não aceita outro certificado), então divulgue o endereço da página. Aplicativos que tentam um endereço bloqueado conectam aqui e recebem recusa.')}
              </p>
              {s.redirect_http && s.enabled && !d.redirect_active && (
                <p className="pl-11.5 text-[11px] text-warning">{t('Inativo: a página está fora do ar.')}</p>
              )}
            </div>
          </div>
          <div className="space-y-2">
            <label className="text-xs font-medium text-ink" htmlFor="bp-msg">
              {t('Recado na página (opcional)')}
            </label>
            <Textarea
              id="bp-msg"
              value={msg}
              maxLength={500}
              disabled={!isAdmin}
              placeholder={t('Ex.: Dúvidas sobre um bloqueio? Mande mensagem no grupo da família.')}
              onChange={(e) => setMsg(e.target.value)}
              rows={3}
            />
            {isAdmin && msg.trim() !== saved.trim() && (
              <Button size="sm" variant="primary" loading={save.isPending} onClick={() => set({ message: msg })}>
                {t('Salvar recado')}
              </Button>
            )}
            <p className="text-[11px] text-muted">
              {t('Dica: crie um registro local (DNS → Registros locais) como heimdall.lan apontando para este servidor, para a família abrir http://heimdall.lan.')}
            </p>
          </div>
        </div>
      )}
    </Card>
  )
}
