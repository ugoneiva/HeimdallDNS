// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 JLW Security

import { useEffect, useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Ban, Ellipsis, LockOpen, Search, ShieldBan, UsersRound } from 'lucide-react'
import { api } from '../api'
import type { Device } from '../types'
import { ago, fmtInt, fmtPct } from '../lib/format'
import { Button, Card, Input, Segmented, StatusBadge, cx } from '../components/ui'
import { useCan } from '../lib/auth'
import { Radar } from '../components/Radar'
import { DeviceModal } from './DeviceModal'
import { EmptyArt } from '../components/art'
import { locale, t } from '../lib/i18n'

type Filter = 'all' | 'active' | 'isolated' | 'rules'

export function useDevices() {
  return useQuery({ queryKey: ['clients'], queryFn: () => api<Device[]>('/api/clients'), refetchInterval: 5000 })
}

export function Devices({ openId, onOpen }: { openId: string | null; onOpen: (id: string | null) => void }) {
  const { data = [], isLoading } = useDevices()
  const qc = useQueryClient()
  const [q, setQ] = useState('')
  const [filter, setFilter] = useState<Filter>('all')
  const [now, setNow] = useState(Date.now())
  useEffect(() => {
    const t = setInterval(() => setNow(Date.now()), 2000)
    return () => clearInterval(t)
  }, [])

  const canOperate = useCan('operator')
  const toggle = useMutation({
    mutationFn: ({ d, on }: { d: Device; on: boolean }) =>
      api(`/api/clients/${encodeURIComponent(d.id)}/${on ? 'release' : 'isolate'}`, {
        method: 'POST',
        body: on ? undefined : { reason: t('Bloqueado manualmente pelo painel') },
      }),
    onSettled: () => {
      qc.invalidateQueries({ queryKey: ['clients'] })
      qc.invalidateQueries({ queryKey: ['topology'] })
    },
  })

  const active = data.filter((d) => now - Date.parse(d.last_seen) < 5 * 60_000).length
  const isolated = data.filter((d) => d.settings.isolated).length
  const withRules = data.filter((d) => (d.settings.deny?.length ?? 0) + (d.settings.allow?.length ?? 0) > 0 || d.settings.skip_global_lists).length

  const rows = useMemo(() => {
    const term = q.trim().toLowerCase()
    return data.filter((d) => {
      if (filter === 'active' && now - Date.parse(d.last_seen) >= 5 * 60_000) return false
      if (filter === 'isolated' && !d.settings.isolated) return false
      if (filter === 'rules' && !((d.settings.deny?.length ?? 0) + (d.settings.allow?.length ?? 0) || d.settings.skip_global_lists)) return false
      if (!term) return true
      return [d.display, d.hostname, d.vendor, d.mac, ...d.ips].some((v) => v?.toLowerCase().includes(term))
    })
    // Ordem estável (por nome): as linhas não trocam de lugar a cada atualização,
    // o que evitaria clicar no interruptor do aparelho errado.
    .sort((a, b) => a.display.localeCompare(b.display, locale, { numeric: true }) || a.id.localeCompare(b.id))
  }, [data, q, filter, now])

  const open = data.find((d) => d.id === openId) ?? null

  return (
    <div className="space-y-5">
      <div className="grid gap-5 lg:grid-cols-[280px_1fr]">
        <Card title={t('Radar')} subtitle={t('Dispositivos ativos nos últimos 30 minutos')}>
          <Radar devices={data} now={now} />
        </Card>
        <div className="grid grid-cols-2 gap-3 self-start sm:grid-cols-4">
          {[
            [t('Dispositivos conhecidos'), data.length],
            [t('Ativos (5 min)'), active],
            [t('Isolados'), isolated],
            [t('Com regras próprias'), withRules],
          ].map(([l, v]) => (
            <div key={l} className="rounded-xl border border-line bg-surface px-4 py-3.5">
              <p className="text-xs text-muted">{l}</p>
              <p className="mt-1 text-2xl font-semibold text-ink">{fmtInt(v as number)}</p>
            </div>
          ))}
          <p className="col-span-full text-xs leading-relaxed text-muted">
            {t('O botão')}{' '}<strong className="text-ink-2">{t('Bloquear')}</strong>{' '}{t('corta a internet do aparelho na hora (o DNS passa a recusar tudo). Use')}{' '}<Ellipsis className="inline size-3.5" aria-label={t('detalhes')} />{' '}{t('para escolher o modo, liberar exceções ou criar regras só para aquele aparelho.')}
          </p>
        </div>
      </div>

      <Card pad={false}>
        <div className="flex flex-wrap items-center gap-3 border-b border-line p-4">
          <div className="relative w-full sm:w-72">
            <Search className="pointer-events-none absolute top-2.5 left-3 size-4 text-muted" aria-hidden />
            <Input value={q} onChange={(e) => setQ(e.target.value)} placeholder={t('Nome, IP, MAC, fabricante…')} className="pl-9" aria-label={t('Buscar dispositivo')} />
          </div>
          <Segmented
            label={t('Mostrar')}
            value={filter}
            onChange={setFilter}
            options={[
              { value: 'all', label: t('Todos') },
              { value: 'active', label: t('Ativos') },
              { value: 'isolated', label: t(t('Isolados')) },
              { value: 'rules', label: t('Com regras') },
            ]}
          />
          <a
            href="#/grupos"
            className="ml-auto inline-flex items-center gap-1.5 rounded-lg border border-line-strong px-3 py-1.5 text-xs font-medium text-ink-2 hover:bg-surface-2 hover:text-ink"
          >
            <UsersRound className="size-3.5" aria-hidden />
            {t('Grupos e horários')}
          </a>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full min-w-[760px] text-sm">
            <thead className="text-left text-xs text-muted">
              <tr className="border-b border-line">
                <th className="px-4 py-2.5 font-medium">{t('Dispositivo')}</th>
                <th className="px-3 py-2.5 font-medium">{t('Endereço')}</th>
                <th className="px-3 py-2.5 font-medium">{t('Visto')}</th>
                <th className="px-3 py-2.5 text-right font-medium">{t('Consultas')}</th>
                <th className="px-3 py-2.5 text-right font-medium">{t('Bloqueadas')}</th>
                <th className="px-3 py-2.5 font-medium">{t('Estado')}</th>
                <th className="px-3 py-2.5 font-medium">{t('Internet')}</th>
                <th className="w-10 px-3 py-2.5" />
              </tr>
            </thead>
            <tbody>
              {rows.map((d) => {
                const fresh = now - Date.parse(d.last_seen) < 60_000
                const rules = (d.settings.deny?.length ?? 0) + (d.settings.allow?.length ?? 0) > 0 || d.settings.skip_global_lists
                return (
                  <tr key={d.id} className="border-b border-line last:border-0 hover:bg-surface-2">
                    <td className="px-4 py-2.5">
                      <button onClick={() => onOpen(d.id)} className="text-left">
                        <span className="flex items-center gap-2 font-medium text-ink hover:text-accent">
                          <span
                            aria-hidden
                            className={cx('size-2 shrink-0 rounded-full', d.settings.isolated ? 'bg-critical' : fresh ? 'bg-good' : 'bg-surface-3')}
                          />
                          {d.display}
                        </span>
                        <span className="ml-4 block text-xs text-muted">
                          {[d.hostname !== d.display && d.hostname, d.vendor].filter(Boolean).join(' · ') || '—'}
                        </span>
                      </button>
                    </td>
                    <td className="px-3 py-2.5 font-mono text-xs text-ink-2">
                      {d.ips[0] ?? '—'}
                      {d.ips.length > 1 && <span className="text-muted"> +{d.ips.length - 1}</span>}
                      <span className="block text-muted">{d.mac ?? t('MAC desconhecido')}</span>
                    </td>
                    <td className="px-3 py-2.5 text-xs whitespace-nowrap text-ink-2">{ago(d.last_seen, now)}</td>
                    <td className="tabular px-3 py-2.5 text-right text-ink-2">{fmtInt(d.queries)}</td>
                    <td className="tabular px-3 py-2.5 text-right text-ink-2">
                      {fmtInt(d.blocked)}
                      <span className="block text-[11px] text-muted">{d.queries ? fmtPct((d.blocked / d.queries) * 100) : '—'}</span>
                    </td>
                    <td className="px-3 py-2.5">
                      {d.settings.isolated ? (
                        <StatusBadge tone="critical">{t('Isolado')}</StatusBadge>
                      ) : rules ? (
                        <StatusBadge tone="accent">{t('Regras próprias')}</StatusBadge>
                      ) : (
                        <StatusBadge tone="neutral">{t('Normal')}</StatusBadge>
                      )}
                    </td>
                    <td className="px-3 py-2.5">
                      {canOperate && (
                        <Button
                          size="sm"
                          variant={d.settings.isolated ? 'secondary' : 'ghost'}
                          className={d.settings.isolated ? '' : 'text-critical-ink hover:bg-critical-soft'}
                          icon={d.settings.isolated ? <LockOpen className="size-3.5" /> : <Ban className="size-3.5" />}
                          loading={toggle.isPending && toggle.variables?.d.id === d.id}
                          aria-label={d.settings.isolated ? t('Desbloquear {nome}', { nome: d.display }) : t('Bloquear {nome}', { nome: d.display })}
                          onClick={() => toggle.mutate({ d, on: !!d.settings.isolated })}
                        >
                          {d.settings.isolated ? t('Desbloquear') : t('Bloquear')}
                        </Button>
                      )}
                    </td>
                    <td className="px-3 py-2.5">
                      <button onClick={() => onOpen(d.id)} aria-label={t('Detalhes de {nome}', { nome: d.display })} className="rounded-md p-1.5 text-muted hover:bg-surface-3 hover:text-ink">
                        <Ellipsis className="size-4" />
                      </button>
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </table>
          {!isLoading && rows.length === 0 && (
            <div className="flex flex-col items-center gap-2 py-10 text-sm text-muted">
              <EmptyArt kind="radar" className="h-20" />
              <p className="flex items-center gap-2">
                <ShieldBan className="size-4" aria-hidden />
                {data.length ? t('Nenhum dispositivo com esse filtro.') : t('Nenhum dispositivo consultou o DNS ainda.')}
              </p>
            </div>
          )}
        </div>
      </Card>

      <DeviceModal device={open} onClose={() => onOpen(null)} />
    </div>
  )
}
