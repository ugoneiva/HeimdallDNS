// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 JLW Security

import { useEffect, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Clock, Plus, Search, Sparkles, Trash, Users } from 'lucide-react'
import { api } from '../api'
import type { DeviceGroup, GroupSchedule } from '../types'
import { useCan } from '../lib/auth'
import { webCategory } from './WebFilter'
import { useDevices } from './Devices'
import { Button, Card, ErrorNote, Field, Input, LabeledSwitch, Modal, StatusBadge, Textarea, cx } from '../components/ui'
import { t } from '../lib/i18n'

export function useGroups() {
  return useQuery({ queryKey: ['groups'], queryFn: () => api<DeviceGroup[]>('/api/groups'), refetchInterval: 30_000 })
}

const dayNames = [t('Dom'), t('Seg'), t('Ter'), t('Qua'), t('Qui'), t('Sex'), t('Sáb')]
const lines = (s: string) =>
  s
    .split('\n')
    .map((l) => l.trim())
    .filter(Boolean)

function describe(s: GroupSchedule): string {
  const days = !s.days?.length || s.days.length === 7 ? t('todo dia') : s.days.map((d) => dayNames[d]).join(', ')
  const hours = s.start === s.end ? t('o dia inteiro') : `${s.start}–${s.end}`
  return `${days}, ${hours}`
}

// Abre "Novo grupo" de qualquer lugar do painel (filtro web, janela do aparelho…).
type NewGroupRequest = { members?: string[]; onCreated?: (id: string) => void }
const groupBus = new EventTarget()
export function openNewGroup(req: NewGroupRequest = {}) {
  groupBus.dispatchEvent(new CustomEvent<NewGroupRequest>('new', { detail: req }))
}

const blankGroup = (members: string[] = []): DeviceGroup => ({ id: '', name: '', schedules: [], members, active: [] })

// Modelos para começar rápido; tudo pode ser mudado antes de salvar.
const presets: { id: string; label: string; make: () => Partial<DeviceGroup> }[] = [
  {
    id: 'criancas',
    label: t('Crianças'),
    make: () => ({
      name: t('Crianças'),
      description: t('Conteúdo impróprio bloqueado e internet pausada à noite'),
      categories: ['adulto', 'apostas', 'namoro', 'drogas', 'bypass'],
      safesearch: true,
      schedules: [{ name: t('noite'), start: '22:00', end: '07:00', days: [], block_all: true }],
    }),
  },
  {
    id: 'visitantes',
    label: t('Visitantes'),
    make: () => ({
      name: t('Visitantes'),
      description: t('Aparelhos de quem está de passagem'),
      categories: ['ameacas', 'adulto', 'apostas', 'pirataria'],
    }),
  },
  {
    id: 'trabalho',
    label: t('Trabalho'),
    make: () => ({
      name: t('Trabalho'),
      description: t('Sem distrações no horário de expediente'),
      categories: ['ameacas', 'adulto', 'apostas'],
      schedules: [{ name: t('expediente'), start: '08:00', end: '18:00', days: [1, 2, 3, 4, 5], categories: ['redes-sociais', 'jogos', 'streaming'] }],
    }),
  },
]

/** Salva um grupo e acerta quem é membro (a escolha de grupo fica em cada aparelho). */
function useSaveGroup() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: async ({ all, group, members, remove }: { all: DeviceGroup[]; group?: DeviceGroup; members?: string[]; remove?: string }) => {
      const next = remove ? all.filter((x) => x.id !== remove) : group?.id ? all.map((x) => (x.id === group.id ? group : x)) : [...all, group!]
      const saved = await api<DeviceGroup[]>('/api/groups', {
        method: 'PUT',
        // O servidor não aceita os campos calculados (membros e ativos).
        body: { groups: next.map(({ members: _m, active: _a, ...g }) => g) },
      })
      let id = group?.id ?? ''
      if (group && !id) id = saved.find((g) => !all.some((o) => o.id === g.id))?.id ?? ''
      if (group && id && members) {
        // Num grupo novo ninguém é membro ainda (os pré-marcados também entram).
        const current = group.id ? group.members : []
        const before = new Set(current)
        const after = new Set(members)
        const changes = [
          ...members.filter((m) => !before.has(m)).map((m) => ({ m, group: id })),
          ...current.filter((m) => !after.has(m)).map((m) => ({ m, group: '' })),
        ]
        for (const c of changes) {
          await api(`/api/clients/${encodeURIComponent(c.m)}`, { method: 'PATCH', body: { group: c.group } })
        }
      }
      return { saved, id }
    },
    onSuccess: ({ saved }) => {
      qc.setQueryData(['groups'], saved)
      qc.invalidateQueries({ queryKey: ['groups'] })
      qc.invalidateQueries({ queryKey: ['clients'] })
      qc.invalidateQueries({ queryKey: ['webfilter'] })
    },
  })
}

/** Janela "Novo grupo" global, aberta por openNewGroup(). */
export function NewGroupModal() {
  const groups = useGroups()
  const save = useSaveGroup()
  const [req, setReq] = useState<NewGroupRequest | null>(null)
  const [group, setGroup] = useState<DeviceGroup | null>(null)
  useEffect(() => {
    const h = (e: Event) => {
      const r = (e as CustomEvent<NewGroupRequest>).detail ?? {}
      save.reset()
      setReq(r)
      setGroup(blankGroup(r.members))
    }
    groupBus.addEventListener('new', h)
    return () => groupBus.removeEventListener('new', h)
  }, [])
  return (
    <GroupEditor
      group={group}
      onClose={() => setGroup(null)}
      onSave={(g, members) =>
        save.mutate(
          { all: groups.data ?? [], group: g, members },
          {
            onSuccess: ({ id }) => {
              req?.onCreated?.(id)
              setGroup(null)
            },
          },
        )
      }
      onDelete={() => {}}
      saving={save.isPending}
      error={save.error}
      presets
      onPreset={(p) => setGroup({ ...blankGroup(group?.members), ...p.make() })}
    />
  )
}

/** Página Grupos e horários. */
export function GroupsPage() {
  return (
    <div className="space-y-5">
      <ol className="grid gap-3 text-xs text-ink-2 sm:grid-cols-3">
        {[
          t('Crie o grupo: use um modelo (Crianças, Visitantes, Trabalho) ou comece do zero.'),
          t('Diga o que bloquear: categorias do filtro web, serviços, domínios e horários.'),
          t('Marque os aparelhos do grupo, aqui mesmo ou na janela de cada aparelho.'),
        ].map((txt, i) => (
          <li key={i} className="flex gap-2.5 rounded-lg border border-line bg-surface p-3">
            <span className="grid size-6 shrink-0 place-items-center rounded-full bg-accent-soft text-[11px] font-semibold text-accent">{i + 1}</span>
            {txt}
          </li>
        ))}
      </ol>
      <GroupsCard />
    </div>
  )
}

export function GroupsCard() {
  const admin = useCan('admin')
  const groups = useGroups()
  const save = useSaveGroup()
  const [editing, setEditing] = useState<DeviceGroup | null>(null)
  const list = groups.data ?? []
  const startNew = (preset?: (typeof presets)[number]) => {
    save.reset()
    setEditing({ ...blankGroup(), ...(preset?.make() ?? {}) })
  }
  return (
    <Card
      title={t('Grupos e horários')}
      subtitle={t('Regras para vários aparelhos de uma vez: Crianças, Visitantes, Financeiro…')}
      actions={
        admin ? (
          <Button size="sm" variant="primary" icon={<Plus className="size-3.5" />} onClick={() => startNew()}>
            {t('Novo grupo')}
          </Button>
        ) : undefined
      }
    >
      <ErrorNote error={groups.error || save.error} />
      {list.length === 0 ? (
        <div className="flex flex-col items-center gap-3 py-6 text-center">
          <Users className="size-8 text-muted" aria-hidden />
          <p className="max-w-md text-sm text-ink-2">
            {t('Nenhum grupo ainda. Comece por um modelo pronto ou crie do zero; dá para mudar tudo depois.')}
          </p>
          {admin && (
            <div className="flex flex-wrap justify-center gap-2">
              {presets.map((p) => (
                <Button key={p.id} variant="secondary" icon={<Sparkles className="size-3.5" />} onClick={() => startNew(p)}>
                  {p.label}
                </Button>
              ))}
              <Button variant="primary" icon={<Plus className="size-3.5" />} onClick={() => startNew()}>
                {t('Grupo em branco')}
              </Button>
            </div>
          )}
        </div>
      ) : (
        <ul className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
          {list.map((g) => (
            <li key={g.id} className="rounded-lg border border-line p-3">
              <div className="mb-1.5 flex items-center gap-2">
                <Users className="size-4 text-muted" aria-hidden />
                <span className="flex-1 font-medium text-ink">{g.name}</span>
                <span className="text-xs text-muted">{g.members.length}{' '}{t('aparelho(s)')}</span>
              </div>
              {g.description && <p className="mb-1.5 text-xs text-ink-2">{g.description}</p>}
              <p className="text-xs text-ink-2">
                {(g.deny?.length ?? 0) > 0 ? t('Sempre bloqueia: {regras}', { regras: g.deny!.join(', ') }) : (g.categories?.length ?? 0) > 0 ? '' : t('Sem bloqueio fixo')}
                {g.skip_global_lists ? t(' · sem as listas globais') : ''}
              </p>
              {((g.categories?.length ?? 0) > 0 || g.safesearch) && (
                <p className="mt-1 flex flex-wrap gap-1">
                  {(g.categories ?? []).map((c) => (
                    <StatusBadge key={c} tone="critical">
                      {webCategory[c]?.name ?? c}
                    </StatusBadge>
                  ))}
                  {g.safesearch && <StatusBadge tone="good">{t('busca segura')}</StatusBadge>}
                </p>
              )}
              {(g.schedules ?? []).length > 0 && (
                <ul className="mt-2 space-y-1">
                  {g.schedules!.map((s) => (
                    <li key={s.name} className="flex items-center gap-1.5 text-xs text-ink-2">
                      <Clock className="size-3.5 shrink-0 text-muted" aria-hidden />
                      <span className="flex-1">
                        <strong className="text-ink">{s.name}</strong> · {describe(s)} · {s.block_all ? t('pausa total') : (s.deny ?? []).join(', ')}
                      </span>
                      {s.disabled ? (
                        <StatusBadge tone="neutral">{t('desligado')}</StatusBadge>
                      ) : g.active.includes(s.name) ? (
                        <StatusBadge tone="warning">{t('valendo agora')}</StatusBadge>
                      ) : null}
                    </li>
                  ))}
                </ul>
              )}
              {admin && (
                <div className="mt-2 flex justify-end">
                  <Button size="sm" variant="ghost" onClick={() => setEditing(g)}>
                    {t('Editar')}
                  </Button>
                </div>
              )}
            </li>
          ))}
        </ul>
      )}
      <GroupEditor
        group={editing}
        onClose={() => setEditing(null)}
        onSave={(g, members) => save.mutate({ all: list, group: g, members }, { onSuccess: () => setEditing(null) })}
        onDelete={(g) => save.mutate({ all: list, remove: g.id }, { onSuccess: () => setEditing(null) })}
        saving={save.isPending}
        error={save.error}
        presets={editing && !editing.id}
        onPreset={(p) => setEditing({ ...blankGroup(), ...p.make() })}
      />
    </Card>
  )
}

const emptySchedule = (): GroupSchedule => ({ name: '', start: '22:00', end: '07:00', days: [], deny: ['service:social'] })

function GroupEditor({ group, onClose, onSave, onDelete, saving, error, presets: showPresets, onPreset }: {
  group: DeviceGroup | null
  onClose: () => void
  onSave: (g: DeviceGroup, members: string[]) => void
  onDelete: (g: DeviceGroup) => void
  saving: boolean
  error: unknown
  presets?: boolean | null
  onPreset?: (p: (typeof presets)[number]) => void
}) {
  const [g, setG] = useState<DeviceGroup | null>(group)
  const [deny, setDeny] = useState('')
  const [members, setMembers] = useState<string[]>([])
  const [confirmDel, setConfirmDel] = useState(false)
  useEffect(() => {
    setG(group)
    setDeny((group?.deny ?? []).join('\n'))
    setMembers(group?.members ?? [])
    setConfirmDel(false)
  }, [group])
  if (!g) return null
  const setSched = (i: number, s: GroupSchedule) => setG({ ...g, schedules: (g.schedules ?? []).map((x, j) => (j === i ? s : x)) })
  return (
    <Modal open={!!group} onClose={onClose} title={g.id ? t('Grupo {nome}', { nome: g.name }) : t('Novo grupo')} wide>
      <form
        className="space-y-4"
        onSubmit={(e) => {
          e.preventDefault()
          onSave({ ...g, deny: lines(deny) }, members)
        }}
      >
        {showPresets && onPreset && (
          <div className="flex flex-wrap items-center gap-1.5 rounded-lg border border-dashed border-line-strong p-2.5">
            <span className="mr-1 flex items-center gap-1 text-xs text-ink-2">
              <Sparkles className="size-3.5 text-accent" aria-hidden />
              {t('Começar de um modelo:')}
            </span>
            {presets.map((p) => (
              <Button key={p.id} size="sm" variant="ghost" onClick={() => onPreset(p)}>
                {p.label}
              </Button>
            ))}
          </div>
        )}
        <div className="grid gap-3 sm:grid-cols-2">
          <Field label={t('Nome')}>
            <Input value={g.name} onChange={(e) => setG({ ...g, name: e.target.value })} required placeholder={t('Crianças')} />
          </Field>
          <Field label={t('Descrição')}>
            <Input value={g.description ?? ''} onChange={(e) => setG({ ...g, description: e.target.value })} />
          </Field>
        </div>
        <Field label={t('Sempre bloquear (um por linha)')} hint={t('Domínio (com subdomínios), service:tiktok, service:social, /regex/…')}>
          <Textarea rows={3} value={deny} onChange={(e) => setDeny(e.target.value)} placeholder={t('service:jogos\napostas.com')} />
        </Field>
        <LabeledSwitch
          checked={!g.skip_global_lists}
          onChange={(v) => setG({ ...g, skip_global_lists: !v })}
          label={t('Aplicar também as listas de bloqueio globais')}
        />
        <Field label={t('Filtro web: sempre bloquear as categorias')}>
          <CategoryPicker value={g.categories ?? []} onChange={(categories) => setG({ ...g, categories })} />
        </Field>
        <LabeledSwitch
          checked={!!g.safesearch}
          onChange={(v) => setG({ ...g, safesearch: v })}
          label={t('Busca segura (Google, Bing, DuckDuckGo) e YouTube restrito para este grupo')}
        />

        <MemberPicker value={members} onChange={setMembers} />

        <div>
          <div className="mb-2 flex items-center">
            <p className="flex-1 text-xs font-semibold text-ink">{t('Horários')}</p>
            <Button size="sm" variant="ghost" icon={<Plus className="size-3.5" />} onClick={() => setG({ ...g, schedules: [...(g.schedules ?? []), emptySchedule()] })}>
              {t('Adicionar horário')}
            </Button>
          </div>
          <div className="space-y-3">
            {(g.schedules ?? []).map((s, i) => (
              <ScheduleEditor
                key={i}
                s={s}
                onChange={(ns) => setSched(i, ns)}
                onRemove={() => setG({ ...g, schedules: (g.schedules ?? []).filter((_, j) => j !== i) })}
              />
            ))}
            {(g.schedules ?? []).length === 0 && <p className="text-xs text-muted">{t('Sem horários: as regras acima valem o tempo todo.')}</p>}
          </div>
        </div>

        <ErrorNote error={error} />
        <div className="flex items-center justify-between gap-2">
          {g.id ? (
            <Button
              variant={confirmDel ? 'danger' : 'ghost'}
              icon={<Trash className="size-4" />}
              onClick={() => (confirmDel ? onDelete(g) : setConfirmDel(true))}
            >
              {confirmDel ? t('Confirmar: os aparelhos ficam sem grupo') : t('Excluir grupo')}
            </Button>
          ) : (
            <span />
          )}
          <Button type="submit" variant="primary" loading={saving}>
            {t('Salvar')}
          </Button>
        </div>
      </form>
    </Modal>
  )
}

function ScheduleEditor({ s, onChange, onRemove }: { s: GroupSchedule; onChange: (s: GroupSchedule) => void; onRemove: () => void }) {
  const days = s.days ?? []
  const toggleDay = (d: number) => onChange({ ...s, days: days.includes(d) ? days.filter((x) => x !== d) : [...days, d].sort() })
  return (
    <div className={cx('space-y-3 rounded-lg border border-line p-3', s.disabled && 'opacity-60')}>
      <div className="grid gap-2 sm:grid-cols-[1fr_110px_110px_auto]">
        <Input value={s.name} onChange={(e) => onChange({ ...s, name: e.target.value })} placeholder={t('nome (ex.: noite)')} aria-label={t('Nome do horário')} required />
        <Input type="time" value={s.start} onChange={(e) => onChange({ ...s, start: e.target.value })} aria-label={t('Início')} required />
        <Input type="time" value={s.end} onChange={(e) => onChange({ ...s, end: e.target.value })} aria-label={t('Fim')} required />
        <Button variant="ghost" aria-label={t('Remover horário')} icon={<Trash className="size-4" />} onClick={onRemove} />
      </div>
      <div className="flex flex-wrap items-center gap-1.5">
        {dayNames.map((n, d) => (
          <button
            key={n}
            type="button"
            aria-pressed={days.includes(d)}
            onClick={() => toggleDay(d)}
            className={cx(
              'rounded-full border px-2.5 py-1 text-xs',
              days.includes(d) ? 'border-accent bg-accent-soft text-ink' : 'border-line-strong text-ink-2',
            )}
          >
            {n}
          </button>
        ))}
        <span className="text-[11px] text-muted">{days.length === 0 ? t('nenhum marcado = todo dia') : ''}{' '}{t('· fim antes do início passa da meia-noite')}</span>
      </div>
      <LabeledSwitch checked={!!s.block_all} onChange={(v) => onChange({ ...s, block_all: v })} label={t('Pausa total: bloqueia toda a internet nesse horário (menos os liberados abaixo)')} />
      <div className="grid gap-3 sm:grid-cols-2">
        {!s.block_all && (
          <Field label={t('Bloquear nesse horário')}>
            <Textarea rows={2} value={(s.deny ?? []).join('\n')} onChange={(e) => onChange({ ...s, deny: lines(e.target.value) })} placeholder={t('service:social')} />
          </Field>
        )}
        <Field label={t('Liberar nesse horário')}>
          <Textarea rows={2} value={(s.allow ?? []).join('\n')} onChange={(e) => onChange({ ...s, allow: lines(e.target.value) })} placeholder={t('escola.edu.br')} />
        </Field>
      </div>
      {!s.block_all && (
        <Field label={t('Filtro web: bloquear nesse horário as categorias')}>
          <CategoryPicker value={s.categories ?? []} onChange={(categories) => onChange({ ...s, categories })} />
        </Field>
      )}
      <LabeledSwitch checked={!s.disabled} onChange={(v) => onChange({ ...s, disabled: !v })} label={t('Horário ligado')} />
    </div>
  )
}

/** Escolha dos aparelhos do grupo, com busca. */
function MemberPicker({ value, onChange }: { value: string[]; onChange: (v: string[]) => void }) {
  const devices = useDevices()
  const [q, setQ] = useState('')
  // Os que já eram do grupo ao abrir ficam em cima; a ordem não muda enquanto
  // se marca (senão o próximo clique cai em outro aparelho).
  const [initial] = useState(() => new Set(value))
  const all = devices.data ?? []
  const needle = q.trim().toLowerCase()
  const shown = all
    .filter((d) => !needle || [d.display, d.hostname, d.vendor, d.mac, ...d.ips].some((x) => x?.toLowerCase().includes(needle)))
    .sort((a, b) => Number(initial.has(b.id)) - Number(initial.has(a.id)) || a.display.localeCompare(b.display))
  const toggle = (id: string) => onChange(value.includes(id) ? value.filter((x) => x !== id) : [...value, id])
  return (
    <div>
      <div className="mb-2 flex flex-wrap items-center gap-2">
        <p className="flex-1 text-xs font-semibold text-ink">
          {t('Aparelhos do grupo')} <span className="font-normal text-muted">({value.length})</span>
        </p>
        <div className="relative w-full sm:w-56">
          <Search className="pointer-events-none absolute top-2 left-2.5 size-3.5 text-muted" aria-hidden />
          <Input value={q} onChange={(e) => setQ(e.target.value)} placeholder={t('Buscar aparelho…')} className="h-8 pl-8 text-xs" aria-label={t('Buscar aparelho')} />
        </div>
      </div>
      {all.length === 0 ? (
        <p className="text-xs text-muted">{t('Nenhum aparelho consultou o DNS ainda.')}</p>
      ) : (
        <ul className="grid max-h-48 gap-1 overflow-y-auto rounded-lg border border-line p-1.5 sm:grid-cols-2">
          {shown.map((d) => {
            const on = value.includes(d.id)
            const other = d.settings.group && !on ? d.settings.group : ''
            return (
              <li key={d.id}>
                <label className={cx('flex cursor-pointer items-center gap-2 rounded-md px-2 py-1.5 text-xs', on ? 'bg-accent-soft text-ink' : 'text-ink-2 hover:bg-surface-2')}>
                  <input type="checkbox" checked={on} onChange={() => toggle(d.id)} className="accent-[var(--accent)]" />
                  <span className="min-w-0 flex-1 truncate">
                    {d.display}
                    <span className="ml-1 text-muted">{d.ips[0]}</span>
                  </span>
                  {other && <span className="shrink-0 text-[10px] text-muted">{t('em outro grupo')}</span>}
                </label>
              </li>
            )
          })}
        </ul>
      )}
      <p className="mt-1 text-[11px] text-muted">{t('Cada aparelho fica em um grupo só: marcar aqui tira ele do grupo anterior.')}</p>
    </div>
  )
}

/** Escolha de categorias do filtro web (chips com ícone). */
function CategoryPicker({ value, onChange }: { value: string[]; onChange: (v: string[]) => void }) {
  return (
    <div className="flex flex-wrap gap-1.5">
      {Object.entries(webCategory).map(([id, c]) => {
        const on = value.includes(id)
        const Icon = c.icon
        return (
          <button
            key={id}
            type="button"
            aria-pressed={on}
            title={c.desc}
            onClick={() => onChange(on ? value.filter((x) => x !== id) : [...value, id])}
            className={cx(
              'flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-xs transition-colors',
              on ? 'border-critical/50 bg-critical-soft text-critical-ink' : 'border-line-strong text-ink-2 hover:text-ink',
            )}
          >
            <Icon className="size-3.5" aria-hidden />
            {c.name}
          </button>
        )
      })}
    </div>
  )
}
