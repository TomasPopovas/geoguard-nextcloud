/* GeoGuard settings page. Plain script: no build step. */
(() => {
	'use strict'
	const ISO = 'AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS YE YT ZA ZM ZW'.split(' ')
	const root = document.getElementById('geoguard')
	if (!root) return
	const LANG = (root.dataset.lang || 'en').replace('_', '-')
	const T = (text, vars = {}) => window.t('geoguard', text).replace(/\{(\w+)\}/g, (all, k) => k in vars ? vars[k] : all)
	const names = new Intl.DisplayNames([LANG], { type: 'region' })
	const cname = (c) => c ? names.of(c) : T('Unknown')
	const sorted = ISO.map((c) => [c, names.of(c)]).sort((a, b) => a[1].localeCompare(b[1], LANG))
	const esc = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`)
	const TABS = { overview: T('Overview'), rules: T('Rules'), sources: T('IP databases'), protect: T('Protection'), log: T('Journal') }
	const MODES = { off: [T('Off'), T('Nothing is checked or recorded')], observe: [T('Observe'), T('Let everyone in and write down recommendations on whom to block')], block: [T('Block'), T('Close access according to the rules')] }
	const SURF = { web: [T('Web interface'), T('Sign-in and work in the browser')], dav: [T('Clients and WebDAV'), T('Sync, calendars, contacts')], share: [T('Public links'), T('Files, folders and calls opened by link')], api: ['API', T('Mobile apps and integrations')], admin: [T('Admin area'), T('Settings, apps, accounts')] }
	const REASON = { country: T('Country not allowed'), unknown: T('Country unknown'), ban: T('Automatic ban'), tor: T('Tor exit node'), network: T('Not a trusted network'), trap: T('Trap login'), password: T('Wrong password'), login: T('Signed in'), config: T('Settings changed'), trusted: T('Trusted network'), exception: T('Exception'), nodb: T('No IP databases'), hosting: T('Hosting or VPN'), schedule: T('Outside working hours'), travel: T('Impossible travel'), newcountry: T('New country'), session: T('Session changed country') }
	const ACT = { deny: T('Denied'), would: T('Recommendation: block'), login: T('Sign-in'), fail: T('Wrong password'), fail_old: T('Wrong password'), config: T('Settings'), alert: T('Warning'), logout: T('Session ended') }
	// 1 January 2024 was a Monday
	const DAYS = [1, 2, 3, 4, 5, 6, 7].map((d) => new Date(Date.UTC(2024, 0, d)).toLocaleDateString(LANG, { weekday: 'short', timeZone: 'UTC' }))
	const SRC = { dbip: ['DB-IP Lite', names.of('BE'), T('By itself, once a month')], rir: [T('RIPE NCC and other registries'), names.of('NL'), T('By itself, every night')], cmu: [T('Russian GeoIP (CMU SSOP)'), names.of('RU'), T('File from the personal account')], custom: [T('Your own database'), T('Any'), T('By link once a week, or from a file')] }

	// The page can be light while the system is dark: native checkboxes must follow the page
	const probe = document.createElement('canvas').getContext('2d')
	probe.fillStyle = getComputedStyle(document.body).getPropertyValue('--color-main-background').trim() || '#fff'
	probe.fillRect(0, 0, 1, 1)
	const [red, green, blue] = probe.getImageData(0, 0, 1, 1).data
	root.style.colorScheme = red + green + blue > 382 ? 'light' : 'dark'
	const base = root.dataset.api.replace(/\/state$/, '')
	let st = null
	let rules = null
	let tab = TABS[location.hash.slice(1)] ? location.hash.slice(1) : 'overview'
	let msg = null
	let busy = ''
	let check = null
	let log = { filter: '', rows: null, more: false }

	const api = async (method, path, body) => {
		const headers = { requesttoken: document.head.dataset.requesttoken || window.OC?.requestToken, Accept: 'application/json' }
		if (body && !(body instanceof FormData)) {
			headers['Content-Type'] = 'application/json'
			body = JSON.stringify(body)
		}
		const r = await fetch(base + path, { method, headers, body, credentials: 'same-origin' })
		const j = await r.json().catch(() => null)
		if (!r.ok) throw new Error(j?.error || j?.message || T('Server answered {code}', { code: r.status }))
		return j
	}
	const time = (ts) => ts ? new Date(ts * 1000).toLocaleString(LANG, { day: '2-digit', month: '2-digit', year: '2-digit', hour: '2-digit', minute: '2-digit' }) : '–'
	const num = (n) => Number(n).toLocaleString(LANG)
	const dirty = () => st && JSON.stringify(rules) !== JSON.stringify(st.rules)
	const take = (s) => { st = s; rules = structuredClone(s.rules) }
	const sec = (title, body) => `<section class="gg-sec">${title ? `<h3>${title}</h3>` : ''}${body}</section>`
	const opt = (type, key, value, on, title, text = '') => `<label class="gg-opt"><input type="${type}" name="gg-${key}" data-set="${key}" value="${esc(value)}" ${on ? 'checked' : ''}><span><strong>${title}</strong>${text ? `<br><span class="gg-m">${text}</span>` : ''}</span></label>`
	const countrySelect = (id, label) => `<label>${label}<select id="${id}"><option value="">${T('Choose a country')}</option>${sorted.map(([c, n]) => `<option value="${c}">${esc(n)}</option>`).join('')}</select></label>`

	const views = {
		overview() {
			const s = st.stats
			const me = st.me
			const bars = Object.entries(s.countries)
			const max = Math.max(1, ...bars.map((b) => b[1]))
			return sec('', `
				${st.proxy ? `<p class="gg-note bad">${esc(st.proxy)}</p>` : ''}
				${Object.entries(st.sources).some(([k, v]) => st.rules.use.includes(k) && v.ready) ? '' : `<p class="gg-note bad">${T('None of the selected IP databases is loaded, so every country is let in. Open the IP databases tab.')}</p>`}
				<p class="gg-note ${me.allow ? 'good' : 'bad'}">${T('You come from address {ip}.', { ip: `<strong>${esc(me.ip)}</strong>` })} ${me.reason === 'trusted' ? T('This is a trusted network.') : T('Country: {country}.', { country: esc(cname(me.country)) })} ${me.allow ? T('The rules let you in.') : T('These rules would not let you in, so blocking cannot be turned on with them.')}</p>
				<div class="gg-stats">
					<div><strong>${num(s.deny)}</strong><span class="gg-m">${T('denied in 24 hours')}</span></div>
					<div><strong>${num(s.would)}</strong><span class="gg-m">${T('recommendations to block (observe mode)')}</span></div>
					<div><strong>${num(s.people)}</strong><span class="gg-m">${T('accounts affected')}</span></div>
					<div><strong>${num(s.alert)}</strong><span class="gg-m">${T('sign-in warnings')}</span></div>
					<div><strong>${num(s.fail)}</strong><span class="gg-m">${T('wrong passwords')}</span></div>
				</div>`)
			+ sec(T('Where unwanted requests come from'), bars.length ? bars.map(([c, n]) => `<div class="gg-bar"><span>${esc(cname(c))}</span><span><i style="width:${Math.max(1, n / max * 100)}%"></i></span><span>${num(n)}</span></div>`).join('') : `<p class="gg-m">${T('No such requests in 24 hours.')}</p>`)
			+ sec(T('Check an address'), `<form class="gg-row" id="gg-check"><label>${T('IPv4 or IPv6')}<input type="text" id="gg-ip" value="${esc(check?.ip || '')}"></label><button type="submit">${T('Check')}</button></form><div aria-live="polite">${check ? checkView() : ''}</div>`)
		},
		rules() {
			return sec(T('Mode'), Object.entries(MODES).map(([k, [t, d]]) => opt('radio', 'mode', k, rules.mode === k, t, d)).join(''))
			+ sec(T('Countries'), `
				${opt('radio', 'list', 'allow', rules.list === 'allow', T('Allow only the selected ones'), T('All other countries are closed'))}
				${opt('radio', 'list', 'deny', rules.list === 'deny', T('Block only the selected ones'), T('All other countries are allowed'))}
				<div class="gg-chips">${rules.countries.map((c) => `<span>${esc(cname(c))}<button type="button" data-do="delCountry" data-v="${c}" aria-label="${T('Remove')}: ${esc(cname(c))}">×</button></span>`).join('') || `<p class="gg-m">${T('No countries selected.')}</p>`}</div>
				<div class="gg-row">${countrySelect('gg-country', T('Add a country'))}</div>
				${opt('checkbox', 'unknownAllow', '1', rules.unknownAllow, T('Let in if the country is unknown'), T('If this is off, such addresses are blocked'))}`)
			+ sec(T('What to check'), `<div class="gg-scroll"><table><thead><tr><th>${T('Access point')}</th><th>${T('Rule')}</th><th>${T('What it covers')}</th></tr></thead><tbody>${Object.entries(SURF).map(([k, [t, d]]) => `<tr><th>${t}</th><td><select data-surface="${k}" aria-label="${t}"><option value="list" ${rules.surfaces[k] === 'list' ? 'selected' : ''}>${T('By country list')}</option><option value="nets" ${rules.surfaces[k] === 'nets' ? 'selected' : ''}>${T('Trusted networks only')}</option></select></td><td>${d}</td></tr>`).join('')}</tbody></table></div>`)
			+ sec(T('Exceptions'), `<p class="gg-m">${T('A trusted network always gets in everywhere. A person or group gets access from the given country up to and including the given date.')}</p>
				<div class="gg-scroll"><table><thead><tr><th>${T('Who')}</th><th>${T('From where')}</th><th>${T('Until')}</th><th>${T('Note')}</th><th></th></tr></thead><tbody>${rules.exceptions.map((e, i) => `<tr><th>${{ net: T('Network'), user: T('Person'), group: T('Group') }[e.type]} ${esc(e.value)}</th><td>${e.type === 'net' ? T('Trusted network') : esc(e.countries.map(cname).join(', '))}</td><td>${e.until ? esc(new Date(e.until).toLocaleDateString(LANG, { timeZone: 'UTC' })) + (e.until < new Date().toISOString().slice(0, 10) ? ` <span class="gg-deny">${T('expired')}</span>` : '') : T('No end date')}</td><td>${esc(['Local network', T('Local network')].includes(e.note) ? T('Local network') : e.note)}</td><td><button type="button" data-do="delExc" data-v="${i}">${T('Remove')}</button></td></tr>`).join('')}</tbody></table></div>
				<div class="gg-row"><label>${T('Type')}<select id="gg-et"><option value="user">${T('Person')}</option><option value="group">${T('Group')}</option><option value="net">${T('Trusted network')}</option></select></label><label><span id="gg-evl">${T('Account name')}</span><input type="text" id="gg-ev"></label><span id="gg-ecw">${countrySelect('gg-ec', T('Country'))}</span><label>${T('Until')}<input type="date" id="gg-eu"></label><label>${T('Note')}<input type="text" id="gg-en" maxlength="200"></label><button type="button" data-do="addExc">${T('Add')}</button></div>`)
		},
		sources() {
			return sec(T('Sources'), `<div class="gg-scroll"><table><thead><tr><th>${T('Use')}</th><th>${T('Database')}</th><th>${T('Origin')}</th><th>${T('Updates')}</th><th>${T('Version')}</th><th>${T('Records')}</th><th></th></tr></thead><tbody>${Object.entries(SRC).map(([k, [t, o, u]]) => {
				const s = st.sources[k]
				const file = k !== 'rir'
				return `<tr><td><input type="checkbox" class="gg-use" data-use="${k}" aria-label="${T('Use')}: ${t}" ${rules.use.includes(k) ? 'checked' : ''}></td><th>${t}${s.error ? `<br><span class="gg-deny">${esc(s.error)}</span>` : ''}</th><td>${o}</td><td>${u}</td><td>${s.ready ? `${esc(s.version)}<br><span class="gg-m">${T('loaded {time}', { time: time(s.time) })}</span>` : T('Not loaded')}</td><td>${s.ready ? num(s.count) : ''}</td><td><div class="gg-row">${k !== 'cmu' && (k !== 'custom' || st.rules.customUrl) ? `<button type="button" data-do="update" data-v="${k}">${busy === k ? T('Updating…') : T('Update')}</button>` : ''}${file ? `<button type="button" data-do="pick" data-v="${k}">${busy === k ? T('Uploading…') : T('Upload a file')}</button>` : ''}${s.previous ? `<button type="button" data-do="rollback" data-v="${k}">${T('Restore the previous one')}</button>` : ''}</div></td></tr>`
			}).join('')}</tbody></table></div><input type="file" id="gg-file" hidden accept=".mmdb,.csv,.gz,.zip">
			<p class="gg-m">${T('You can select one database or several. Those not selected take no part in checks and are not updated.')}</p>
			<p class="gg-m">${T('File: MMDB or CSV, also inside gz or zip. A new database replaces the old one only after its size and known addresses are checked.')}</p>
			<div class="gg-row"><label>${T('Link to your own database (https)')}<input type="url" data-text="customUrl" value="${esc(rules.customUrl)}" style="width:420px;max-width:100%"></label></div>`)
			+ (rules.use.length < 2 ? '' : sec(T('When databases disagree'), opt('radio', 'policy', 'priority', rules.policy === 'priority', T('Russian addresses by the Russian GeoIP, the rest by DB-IP'), T('Your own database, if loaded, comes before both. The registries are a fallback'))
				+ opt('radio', 'policy', 'majority', rules.policy === 'majority', T('Majority of votes'), T('At least two databases must agree'))
				+ opt('radio', 'policy', 'strict', rules.policy === 'strict', T('Strict'), T('If they differ in any way, the country counts as unknown'))))
			+ sec('', `<p class="gg-m">${T('Addresses are looked up in local files. Visitor addresses are never sent anywhere.')} <a href="https://db-ip.com" target="_blank" rel="noreferrer noopener">IP Geolocation by DB-IP</a></p>`)
		},
		protect() {
			const a = rules.autoban
			const n = (k, l) => `<label>${l}<input type="number" class="gg-num" min="1" data-ban="${k}" value="${esc(a[k])}"></label>`
			const listBox = (id, title, text) => {
				const x = st.sources[id]
				return opt('checkbox', id, '1', rules[id], title, `${text} ${x.ready ? T('The list has {count} records, updated {time}.', { count: num(x.count), time: time(x.time) }) : T('The list is not loaded yet.')}`)
					+ (x.error ? `<p class="gg-deny">${esc(x.error)}</p>` : '') + `<button type="button" data-do="update" data-v="${id}">${busy === id ? T('Updating…') : T('Update the list')}</button>`
			}
			const sc = rules.schedule
			const si = rules.siem
			const pick = (path, cur, list) => `<select data-pick="${path}">${list.map(([v, t]) => `<option value="${v}" ${v === cur ? 'selected' : ''}>${t}</option>`).join('')}</select>`
			return sec(T('Password guessing'), opt('checkbox', 'autoban.on', '1', a.on, T('Ban the address automatically'), T('Trusted networks are never banned. Add your office there: one forgotten password in a client would lock out everyone behind that address'))
				+ `<div class="gg-row">${n('attempts', T('Wrong passwords'))}${n('minutes', T('Within minutes'))}${n('hours', T('Ban for hours'))}${n('repeatHours', T('Repeat ban, hours'))}</div>`
				+ opt('checkbox', 'traps.on', '1', rules.traps.on, T('Trap logins'), T('An attempt to sign in with such a name bans the address at once'))
				+ `<div class="gg-row"><label>${T('Names, separated by commas')}<input type="text" data-text="traps" value="${esc(rules.traps.names.join(', '))}" style="width:420px;max-width:100%"></label></div>`
				+ (st.realTraps.length ? `<p class="gg-m">${T('These are real accounts: {names}. The trap does not work for them.', { names: esc(st.realTraps.join(', ')) })}</p>` : ''))
			+ sec(T('Accounts'), opt('checkbox', 'newCountry', '1', rules.newCountry, T('Report sign-ins from a new country'), T('A notification and an email to the person and the administrators. The first country is remembered silently'))
				+ opt('checkbox', 'travel.on', '1', rules.travel.on, T('Impossible travel'), T('The person worked in one country and soon signed in from another that could not be reached by plane in that time. This also happens with a VPN'))
				+ `<div class="gg-row"><label>${T('What to do')}${pick('travel.action', rules.travel.action, [['notify', T('Only warn')], ['deny', T('Refuse and warn')]])}</label></div>`
				+ opt('checkbox', 'bindSession', '1', rules.bindSession, T('Tie the session to the country'), T('If the country changes, the person has to sign in again. A stolen cookie will not work from another country')))
			+ sec(T('Sign-in schedule'), opt('checkbox', 'schedule.on', '1', sc.on, T('Limit working hours for groups'), T('People outside these groups are not limited. Trusted networks are always let in. Sync clients stop too'))
				+ (sc.rows.length ? `<div class="gg-scroll"><table><thead><tr><th>${T('Group')}</th><th>${T('Days')}</th><th>${T('Hours')}</th><th></th></tr></thead><tbody>${sc.rows.map((x, i) => `<tr><th>${esc(x.group)}</th><td>${x.days.map((d) => DAYS[d - 1]).join(', ')}</td><td>${esc(x.from)}–${esc(x.to)}${x.from > x.to ? ' ' + T('(next day)') : ''}</td><td><button type="button" data-do="delSched" data-v="${i}">${T('Remove')}</button></td></tr>`).join('')}</tbody></table></div>` : '')
				+ `<div class="gg-row"><label>${T('Group')}<input type="text" id="gg-sg"></label><fieldset class="gg-days"><legend>${T('Days')}</legend>${DAYS.map((d, i) => `<label><input type="checkbox" value="${i + 1}" ${i < 5 ? 'checked' : ''}>${d}</label>`).join('')}</fieldset><label>${T('From')}<input type="time" id="gg-sf" value="08:00"></label><label>${T('To')}<input type="time" id="gg-st" value="20:00"></label><button type="button" data-do="addSched">${T('Add')}</button></div>
				<div class="gg-row"><label>${T('Time zone')}<input type="text" list="gg-tz" data-path="schedule.tz" value="${esc(sc.tz)}"></label><datalist id="gg-tz">${(Intl.supportedValuesOf?.('timeZone') || []).map((z) => `<option value="${z}">`).join('')}</datalist></div>`)
			+ sec(T('Addresses and networks'), listBox('tor', T('Block Tor exit nodes'), '') + listBox('hosting', T('Block hosting providers, data centres and VPN services'), T('This includes company VPNs and other servers that connect to yours. Add your own addresses to the trusted networks first.')))
			+ sec(T('Banned addresses'), st.bans.length ? `<div class="gg-scroll"><table><thead><tr><th>${T('Address')}</th><th>${T('Reason')}</th><th>${T('Until')}</th><th>${T('Times banned')}</th><th></th></tr></thead><tbody>${st.bans.map((b) => `<tr><th>${esc(b.ip)}</th><td>${REASON[b.reason] || esc(b.reason)}</td><td>${time(b.until)}</td><td>${b.strikes}</td><td><button type="button" data-do="unban" data-v="${b.id}">${T('Lift the ban')}</button></td></tr>`).join('')}</tbody></table></div>` : `<p class="gg-m">${T('Nobody is banned now.')}</p>`)
			+ sec(T('Send events to a SIEM'), opt('checkbox', 'siem.on', '1', si.on, T('Send the journal over syslog'), T('Runs with cron, usually every 5 minutes. If the server is unreachable, events wait for the next run. Losses over UDP cannot be noticed'))
				+ `<div class="gg-row"><label>${T('Server')}<input type="text" data-path="siem.host" value="${esc(si.host)}"></label><label>${T('Port')}<input type="number" class="gg-num" data-path="siem.port" value="${esc(si.port)}"></label><label>${T('Protocol')}${pick('siem.proto', si.proto, [['udp', 'UDP'], ['tcp', 'TCP'], ['tls', 'TLS']])}</label><label>${T('Format')}${pick('siem.format', si.format, [['cef', 'CEF'], ['json', 'JSON']])}</label><button type="button" data-do="siemTest">${T('Send a test')}</button></div>`
				+ (st.siem.error ? `<p class="gg-deny">${esc(st.siem.error)}</p>` : st.siem.time ? `<p class="gg-m">${T('Last sent: {time}', { time: time(st.siem.time) })}</p>` : ''))
			+ sec(T('Rules for nginx, nftables and fail2ban'), `<p class="gg-m">${T('Unwanted requests are cut off before Nextcloud. Each file explains how to install it and how to undo it. It holds the saved countries and trusted networks, so export it again after they change or the databases are updated.')}</p>
				<div class="gg-row"><button type="button" data-do="export" data-v="nginx">${T('File for nginx')}</button><button type="button" data-do="export" data-v="nftables">${T('File for nftables')}</button><button type="button" data-do="export" data-v="fail2ban">${T('Settings for fail2ban')}</button></div>`)
		},
		log() {
			const f = { '': T('All'), deny: T('Denied'), would: T('Recommendations'), alert: T('Warnings'), login: T('Sign-ins'), fail: T('Wrong passwords'), config: T('Settings') }
			return sec('', `<div class="gg-row">${Object.entries(f).map(([k, t]) => `<button type="button" data-do="filter" data-v="${k}" aria-pressed="${log.filter === k}" class="${log.filter === k ? 'primary' : ''}">${t}</button>`).join('')}<a class="button" href="${esc(base)}/journal.csv?filter=${log.filter}">${T('Download CSV')}</a><button type="button" data-do="reload">${T('Refresh')}</button></div>
				${!log.rows ? `<p>${T('Loading…')}</p>` : !log.rows.length ? `<p class="gg-m">${T('No records.')}</p>` : `<div class="gg-scroll"><table><thead><tr><th>${T('Time')}</th><th>${T('Address')}</th><th>${T('Country')}</th><th>${T('Account name')}</th><th>${T('Where')}</th><th>${T('Reason')}</th><th>${T('Result')}</th><th>${T('Code')}</th></tr></thead><tbody>${log.rows.map((r) => `<tr><td>${time(r.last_ts)}</td><td>${esc(r.ip)}${r.hits > 1 ? ` <span class="gg-m">×${num(r.hits)}</span>` : ''}</td><td>${r.action === 'config' ? '' : esc(r.reason === 'login' && !r.country ? '' : cname(r.country))}</td><td>${esc(r.account)}</td><td>${SURF[r.surface]?.[0] || ''}</td><td>${REASON[r.reason] || esc(r.reason)}${r.detail && r.action !== 'fail' && r.action !== 'fail_old' ? `<details><summary>${T('Details')}</summary><span class="gg-m gg-detail">${esc(detail(r.detail))}</span></details>` : ''}</td><td class="${r.action === 'deny' ? 'gg-deny' : ''}">${ACT[r.action] || ''}</td><td>${r.action === 'deny' ? esc(r.code) : ''}</td></tr>`).join('')}</tbody></table></div>`}
				${log.more ? `<button type="button" data-do="more">${T('Show more')}</button>` : ''}`)
			+ sec(T('Storage'), `<div class="gg-row"><label>${T('Keep the journal, days')}<input type="number" class="gg-num" min="1" data-text="keepDays" value="${esc(rules.keepDays)}"></label></div>${opt('checkbox', 'digest', '1', rules.digest, T('Weekly summary email to administrators'))}`)
		},
	}
	const detail = (d) => { const m = /^from=([A-Z]{2})$/.exec(d); return m ? T('Previously seen in: {country}', { country: cname(m[1]) }) : d }
	const checkView = () => check.error ? `<p class="gg-deny">${esc(check.error)}</p>` : `<table><tbody>${Object.entries(check.votes).map(([k, c]) => `<tr><th>${SRC[k][0]}</th><td>${esc(c ? cname(c) : T('No data'))}</td></tr>`).join('')}<tr><th>Tor</th><td>${check.tor ? T('Yes') : T('No')}</td></tr>${Object.entries(check.surfaces).map(([k, v]) => `<tr><th>${SURF[k][0]}</th><td><span class="${v.allow ? '' : 'gg-deny'}">${v.allow ? T('Let in') : T('Denied')}</span>: ${v.reason === 'country' ? esc(cname(v.country)) : REASON[v.reason]}</td></tr>`).join('')}</tbody></table><p class="gg-m">${T('By the saved rules, without personal exceptions.')}</p>`

	const draw = () => {
		if (!st) return
		root.innerHTML = `<div class="gg-head"><h2>GeoGuard</h2><div class="gg-mode"><span class="gg-badge ${st.rules.mode}">${MODES[st.rules.mode][0]}</span><button type="button" data-do="observe">${{ off: T('Start observing'), observe: T('Stop observing'), block: T('Back to observing') }[st.rules.mode]}</button></div></div>
			<div class="gg-tabs" role="tablist">${Object.entries(TABS).map(([k, t]) => `<button type="button" role="tab" aria-selected="${tab === k}" data-do="tab" data-v="${k}">${t}</button>`).join('')}</div>
			${views[tab]()}
			<div class="gg-save" id="gg-save"></div>`
		drawSave()
		excFields()
	}
	const drawSave = () => {
		const el = document.getElementById('gg-save')
		if (el) el.innerHTML = `${dirty() ? `<button type="button" class="primary" data-do="save">${T('Save')}</button><button type="button" data-do="reset">${T('Discard changes')}</button>` : ''}<span role="status" class="${msg?.bad ? 'gg-deny' : ''}">${esc(msg?.text || '')}</span>`
	}
	const excFields = () => {
		const t = document.getElementById('gg-et')
		if (!t) return
		document.getElementById('gg-ecw').hidden = t.value === 'net'
		document.getElementById('gg-evl').textContent = { user: T('Account name'), group: T('Group name'), net: T('Address or network, for example {example}', { example: '203.0.113.0/24' }) }[t.value]
	}
	const run = async (fn, ok) => {
		msg = { text: T('Working…') }
		drawSave()
		try {
			await fn()
			msg = { text: ok }
		} catch (e) {
			msg = { text: e.message, bad: true }
		}
		busy = ''
		draw()
	}
	// Unsaved form changes survive a database update or an unban
	const refresh = (s) => { const keep = dirty() ? rules : null; take(s); if (keep) rules = keep }
	const loadLog = async (more) => {
		const rows = await api('GET', `/journal?filter=${log.filter}&offset=${more ? log.rows.length : 0}`)
		log.rows = more ? [...log.rows, ...rows] : rows
		log.more = rows.length === 100
		draw()
	}
	const go = {
		tab(v) { tab = v; msg = null; history.replaceState(null, '', '#' + v); draw(); if (v === 'log') loadLog().catch((e) => { msg = { text: e.message, bad: true }; drawSave() }) },
		save: () => run(async () => take(await api('PUT', '/rules', { rules })), T('Saved')),
		// Changes only the saved mode: edits that are not saved yet stay in the form
		observe: () => run(async () => {
			const mode = st.rules.mode === 'observe' ? 'off' : 'observe'
			const s = await api('PUT', '/rules', { rules: { ...st.rules, mode } })
			rules.mode = mode
			refresh(s)
			if (tab === 'log') await loadLog()
		}, T('Mode changed')),
		reload: () => run(async () => { refresh(await api('GET', '/state')); await loadLog() }, T('Refreshed at {time}', { time: new Date().toLocaleTimeString(LANG) })),
		reset() { rules = structuredClone(st.rules); msg = null; draw() },
		delCountry(v) { rules.countries = rules.countries.filter((c) => c !== v); draw() },
		delExc(v) { rules.exceptions.splice(Number(v), 1); draw() },
		addExc() {
			const g = (id) => document.getElementById(id).value.trim()
			const type = g('gg-et')
			if (!g('gg-ev') || (type !== 'net' && !g('gg-ec'))) {
				msg = { text: type === 'net' ? T('Enter an address or network') : T('Enter a name and a country'), bad: true }
				return drawSave()
			}
			rules.exceptions.push({ type, value: g('gg-ev'), countries: type === 'net' ? [] : [g('gg-ec')], until: g('gg-eu') || null, note: g('gg-en') })
			msg = null
			draw()
		},
		update(v) { busy = v; draw(); return run(async () => refresh(await api('POST', `/sources/${v}/update`)), T('Database updated')) },
		rollback: (v) => run(async () => refresh(await api('POST', `/sources/${v}/rollback`)), T('Previous version restored')),
		unban: (v) => run(async () => refresh(await api('DELETE', `/bans/${v}`)), T('Ban lifted')),
		pick(v) {
			const f = document.getElementById('gg-file')
			f.onchange = () => {
				if (!f.files[0]) return
				const body = new FormData()
				body.append('file', f.files[0])
				busy = v
				draw()
				run(async () => refresh(await api('POST', `/sources/${v}/upload`, body)), T('Database uploaded'))
			}
			f.click()
		},
		delSched(v) { rules.schedule.rows.splice(Number(v), 1); draw() },
		addSched() {
			const g = (id) => document.getElementById(id).value.trim()
			const days = [...root.querySelectorAll('.gg-days input:checked')].map((x) => Number(x.value))
			if (!g('gg-sg') || !days.length || !g('gg-sf') || !g('gg-st')) {
				msg = { text: T('Enter a group, days and hours'), bad: true }
				return drawSave()
			}
			rules.schedule.rows.push({ group: g('gg-sg'), days, from: g('gg-sf'), to: g('gg-st') })
			msg = null
			draw()
		},
		siemTest: () => dirty() ? (msg = { text: T('Save the changes first'), bad: true }, drawSave()) : run(async () => refresh(await api('POST', '/siem/test')), T('Sent. Check that the message has reached your SIEM')),
		export: (v) => run(async () => {
			const r = await fetch(`${base}/export/${v}`, { credentials: 'same-origin' })
			if (!r.ok) throw new Error((await r.json().catch(() => null))?.error || T('Server answered {code}', { code: r.status }))
			const a = document.createElement('a')
			a.href = URL.createObjectURL(await r.blob())
			a.download = { nginx: 'geoguard-nginx.conf', nftables: 'geoguard.nft', fail2ban: 'geoguard-fail2ban.txt' }[v]
			a.click()
			setTimeout(() => URL.revokeObjectURL(a.href), 1000)
		}, T('File is ready')),
		filter(v) { log = { filter: v, rows: null, more: false }; draw(); loadLog() },
		more: () => loadLog(true),
	}
	root.addEventListener('click', (e) => {
		const b = e.target.closest('[data-do]')
		if (b && !busy) go[b.dataset.do](b.dataset.v)
	})
	root.addEventListener('submit', async (e) => {
		e.preventDefault()
		const ip = document.getElementById('gg-ip').value.trim()
		check = await api('GET', '/check?ip=' + encodeURIComponent(ip)).catch((x) => ({ ip, error: x.message }))
		draw()
	})
	root.addEventListener('input', (e) => {
		const { text, ban, path } = e.target.dataset
		if (path) {
			const [a, b] = path.split('.')
			rules[a][b] = e.target.type === 'number' ? Number(e.target.value) : e.target.value.trim()
		} else if (ban) rules.autoban[ban] = Number(e.target.value)
		else if (text === 'traps') rules.traps.names = e.target.value.split(',').map((x) => x.trim().toLowerCase()).filter(Boolean)
		else if (text) rules[text] = text === 'keepDays' ? Number(e.target.value) : e.target.value
		else return
		drawSave()
	})
	root.addEventListener('change', (e) => {
		const t = e.target
		if (t.id === 'gg-country' && t.value) {
			rules.countries = [...new Set([...rules.countries, t.value])].sort()
			draw()
		} else if (t.id === 'gg-et') {
			excFields()
		} else if (t.dataset.use) {
			rules.use = ['custom', 'cmu', 'dbip', 'rir'].filter((k) => k === t.dataset.use ? t.checked : rules.use.includes(k))
			draw()
		} else if (t.dataset.pick) {
			const [a, b] = t.dataset.pick.split('.')
			rules[a][b] = t.value
			drawSave()
		} else if (t.dataset.surface) {
			rules.surfaces[t.dataset.surface] = t.value
			drawSave()
		} else if (t.dataset.set) {
			const [a, b] = t.dataset.set.split('.')
			const v = t.type === 'checkbox' ? t.checked : t.value
			if (b) rules[a][b] = v
			else rules[a] = v
			drawSave()
		}
	})
	window.addEventListener('beforeunload', (e) => { if (dirty()) e.preventDefault() })
	api('GET', '/state').then((s) => { take(s); go.tab(tab) }).catch((e) => { root.innerHTML = `<h2>GeoGuard</h2><p>${esc(e.message)}</p>` })
})()
