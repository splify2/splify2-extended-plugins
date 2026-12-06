'use strict';
'require view';
'require rpc';
'require ui';
'require poll';

var callStatus = rpc.declare({ object: 'recheck', method: 'status' });
var callSet = rpc.declare({ object: 'recheck', method: 'set', params: ['enabled', 'wan', 'strict', 'persist', 'watch_active', 'cache_limit', 'family_limit', 'predict_limit', 'resources'] });
var callForget = rpc.declare({ object: 'recheck', method: 'forget' });

var MODS = ['Разрез', 'Перестановка', 'Ложный TLS', 'Ложный хост', 'Ложный QUIC', 'Фрагменты IP', 'Разрез QUIC', 'Перестановка QUIC', 'Ложный STUN'];

var EVENTS = {
	'direct-ok': ['открывается напрямую', 'ok'],
	'direct-failed': ['напрямую не открывается', 'bad'],
	'probe-start': ['подбор обхода', 'wait'],
	'switch-provisional': ['обход найден', 'ok'],
	'switch-confirmed': ['обход подтверждён', 'ok'],
	'tcp-1620': ['TCP 16–20: подозрение на блокировку по объёму', 'wait'],
	'tcp-1620-unverified': ['TCP 16–20: контроль не воспроизвёл блокировку', 'wait'],
	'tcp-1620-confirmed': ['TCP 16–20: обход подтверждён загрузкой', 'ok'],
	'tcp-1620-no-bypass': ['Блок по объёму, ReCheck не помогает', 'bad'],
	'no-bypass': ['обход не найден', 'bad']
};

/* Numeric DPI9 evidence reasons (src/picker.h). */
var TCP_1620 = {
	13: 'Блок по объёму, ReCheck не помогает',
	14: 'TCP 16–20: подозрение не подтверждено',
	15: 'TCP 16–20: обход подтверждён загрузкой'
};

function transportOf(proto, variant) {
	if (proto === 6) return 'TCP';
	if (variant === 3) return 'STUN';
	if (variant === 4) return 'Discord';
	return 'QUIC';
}

/* Файл памяти движка (DPI7–9, src/state.c). Начиная с DPI8 строка сайта начинается с E:
 * expiry confirmed family proto port epoch variant ip host recipe [succ trials]x9 learned … */
function recipe(f, at) {
	var count = Number(f[at + 1]), mods = [], i, name;
	if (!(count >= 0 && count <= 8) || count % 1) return null;
	for (i = 0; i < count; i++) {
		var kind = Number(f[at + 2 + i * 5]);
		if (isNaN(kind)) return null;
		name = MODS[kind] || ('#' + kind);
		if (mods.indexOf(name) < 0) mods.push(name);
	}
	return { mods: mods, next: at + 2 + count * 5 };
}

function parseMemory(text) {
	var out = { saved: 0, sites: [] }, lines = (text || '').split('\n');
	var head = /^DPI([789]) (\d+)$/.exec((lines[0] || '').trim());
	if (!head) return out;
	out.saved = Number(head[2]);
	lines.slice(1).forEach(function(line) {
		var f = line.trim().split(/\s+/);
		if (f.length < 2 || f[0] === 'F' || f[0] === 'P') return;
		if (f[0] === 'E') f.shift();
		var r = recipe(f, 9);
		if (!r) return;
		var learned = Number(f[r.next + MODS.length * 2]);
		if (isNaN(learned)) return;
		var reason = head[1] === '9' && Number(f[f.length - 1]) > Date.now() ? Number(f[f.length - 5]) : 0;
		out.sites.push({
			host: f[8] === '-' ? '' : f[8], ip: f[7], port: Number(f[4]) || 0,
			transport: transportOf(Number(f[3]), Number(f[6])),
			confirmed: f[1] === '1', mods: r.mods, until: Math.max(learned, Number(f[0]) || 0,
				TCP_1620[reason] ? Number(f[f.length - 1]) : 0),
			reason: TCP_1620[reason] ? 'tcp_1620' : '', status: TCP_1620[reason] || ''
		});
	});
	return out;
}

function groupSites(sites) {
	var by = {}, list = [];
	sites.forEach(function(s) {
		var key = (s.host || s.ip) + '|' + s.transport + (s.reason ? '|' + s.ip + '|' + s.port : ''), row = by[key];
		if (!row) {
			row = by[key] = { host: s.host, transport: s.transport, ips: [], port: s.port, reason: s.reason,
				status: s.status, confirmed: false, mods: [], until: 0 };
			list.push(row);
		}
		if (row.ips.indexOf(s.ip) < 0) row.ips.push(s.ip);
		row.confirmed = row.confirmed || s.confirmed;
		s.mods.forEach(function(m) { if (row.mods.indexOf(m) < 0) row.mods.push(m); });
		row.until = Math.max(row.until, s.until);
	});
	return list.sort(function(a, b) {
		return (b.mods.length > 0) - (a.mods.length > 0) || b.confirmed - a.confirmed ||
			(a.host || a.ips[0]).localeCompare(b.host || b.ips[0]);
	});
}

function parseEvents(text) {
	var out = [];
	(text || '').split('\n').forEach(function(l) {
		var m = /^(\S+) event=(\S+) .*host=(\S+) ip=(\S+) port=(\d+)/.exec(l);
		if (!m || !EVENTS[m[2]]) return;
		out.push({ time: m[1], text: EVENTS[m[2]][0], tone: EVENTS[m[2]][1], host: m[3] === '-' ? '' : m[3], ip: m[4] });
	});
	return out.reverse();
}

function dot(tone) {
	var c = { ok: '#2e7d32', bad: '#c62828', wait: '#9e9e9e' }[tone] || '#9e9e9e';
	return E('span', { 'style': 'display:inline-block;width:.7em;height:.7em;border-radius:50%;margin-right:.5em;background:' + c });
}

function date(sec) {
	return sec > 0 ? new Date(sec * 1000).toLocaleString('ru-RU', { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' }) : '';
}

return view.extend({
	load: function() { return callStatus(); },

	act: function(p, ok) {
		return p.then(function(r) {
			if (r && r.ok === false) throw new Error(r.error || 'Не получилось');
			if (ok) ui.addNotification(null, E('p', ok), 'info');
			return callStatus();
		}).then(L.bind(function(st) {
			this.st = st; this.fill();
		}, this)).catch(function(e) {
			ui.addNotification(null, E('p', e.message), 'danger');
		});
	},

	render: function(st) {
		this.st = st;
		this.box = E('div');
		this.fill();
		poll.add(L.bind(function() {
			if (this.editing) return;
			return callStatus().then(L.bind(function(s) { this.st = s; this.fill(); }, this));
		}, this), 5);
		return E('div', {}, [E('h2', {}, 'ReCheck'), this.box]);
	},

	fill: function() {
		var st = this.st, self = this, mem = parseMemory(st.state), sites = groupSites(mem.sites);
		var bypassed = sites.filter(function(s) { return s.mods.length > 0; });
		var tone = !st.installed ? 'wait' : st.running ? 'ok' : st.enabled ? 'bad' : 'wait';
		var head = !st.installed ? 'Не установлен' : st.conflict && st.enabled ? 'Занят ReCheck в splify2'
			: !st.enabled ? 'Выключен' : st.running ? 'Работает · ' + st.wan_dev : 'Включён, но не запущен';
		var nodes = [];

		if (st.conflict)
			nodes.push(E('div', { 'class': 'alert-message warning' }, st.message));

		nodes.push(E('div', { 'class': 'cbi-section' }, [
			E('div', { 'style': 'display:flex;align-items:center;gap:1em;flex-wrap:wrap' }, [
				E('div', { 'style': 'flex:1;min-width:12em' }, [
					E('h3', { 'style': 'margin:0' }, [dot(tone), head]),
					E('div', { 'style': 'opacity:.7' }, [
						st.version ? 'Версия ' + st.version : '',
						st.running ? ' · очереди ' + st.queue + ' и ' + st.watch_queue : '',
						st.strict ? ' · строгий режим' : ''
					].join(''))
				]),
				E('button', {
					'class': 'cbi-button ' + (st.enabled ? 'cbi-button-negative' : 'cbi-button-positive'),
					'disabled': !st.installed || null,
					'click': function() {
						return self.act(callSet(!st.enabled), st.enabled ? 'ReCheck выключен' : 'ReCheck включён');
					}
				}, st.enabled ? 'Выключить' : 'Включить')
			])
		]));

		nodes.push(E('div', { 'class': 'cbi-section' }, [
			E('div', { 'style': 'display:flex;gap:2em;flex-wrap:wrap;margin-top:1em' }, [
				[sites.length, 'Сайтов изучено'], [bypassed.length, 'С обходом'],
				[st.queued, 'Первых пакетов проверено'], [st.watched, 'Пакетов под наблюдением']
			].map(function(x) {
				return E('div', {}, [E('div', { 'style': 'font-size:1.8em;font-weight:600' }, String(x[0])), E('div', { 'style': 'opacity:.7' }, x[1])]);
			}))
		]));

		var rows = sites.map(function(s) {
			return E('tr', { 'class': 'tr' }, [
				E('td', { 'class': 'td' }, s.host || s.ips[0]),
				E('td', { 'class': 'td' }, s.transport),
				E('td', { 'class': 'td' }, s.mods.length ? s.mods.join(', ') : 'без обхода'),
				E('td', { 'class': 'td', 'data-reason': s.reason }, s.status || (s.mods.length ? (s.confirmed ? 'подтверждён' : 'пробно') : '')),
				E('td', { 'class': 'td' }, s.ips.length > 1 ? s.ips.length + ' адресов' :
					s.reason ? s.ips[0] + ' · порт ' + s.port : s.ips[0]),
				E('td', { 'class': 'td' }, date(s.until / 1000))
			]);
		});
		nodes.push(E('div', { 'class': 'cbi-section' }, [
			E('h3', {}, ['Изученные сайты', mem.saved ? E('small', { 'style': 'opacity:.6;font-weight:normal' }, ' · сохранено ' + date(mem.saved / 1000)) : '']),
			sites.length ? E('div', { 'style': 'max-height:420px;overflow:auto' }, E('table', { 'class': 'table' }, [
				E('tr', { 'class': 'tr table-titles' }, ['Сайт', 'Протокол', 'Обход', '', 'Адрес', 'Помнит до'].map(function(h) { return E('th', { 'class': 'th' }, h); }))
			].concat(rows)))
				: E('em', {}, st.running ? 'Пока пусто: сайты появятся, когда понадобится обход' : 'Пусто'),
			sites.length ? E('div', { 'style': 'margin-top:.5em' }, E('button', {
				'class': 'cbi-button',
				'click': function() { return self.act(callForget(), 'Изученное забыто'); }
			}, 'Забыть всё')) : ''
		]));

		var ev = parseEvents(st.events);
		nodes.push(E('div', { 'class': 'cbi-section' }, [
			E('h3', {}, 'События'),
			ev.length ? E('div', { 'style': 'max-height:300px;overflow:auto' }, ev.map(function(e) {
				return E('div', {}, [dot(e.tone), E('span', { 'style': 'opacity:.6' }, e.time + '  '), E('strong', {}, e.host || e.ip), ' — ' + e.text]);
			})) : E('em', {}, 'Пусто')
		]));

		nodes.push(this.settings());
		L.dom.content(this.box, nodes);
	},

	settings: function() {
		var st = this.st, self = this;
		var wan = E('select', { 'class': 'cbi-input-select' }, (st.interfaces || [st.wan]).map(function(i) {
			var o = E('option', { 'value': i }, i);
			o.selected = (i === st.wan);
			return o;
		}));
		var box = function(v) { var c = E('input', { 'type': 'checkbox' }); c.checked = !!v; return c; };
		var strict = box(st.strict), persist = box(st.persist), watch = box(st.watch_active);
		var res = E('textarea', { 'class': 'cbi-input-textarea', 'rows': 3, 'style': 'width:100%', 'placeholder': 'https://…' }, (st.resources || []).join('\n'));
		var lim = function(v) { return E('input', { 'type': 'number', 'min': 0, 'class': 'cbi-input-text', 'style': 'width:8em', 'value': v }); };
		var cl = lim(st.cache_limit), fl = lim(st.family_limit), pl = lim(st.predict_limit);
		[wan, strict, persist, watch, res, cl, fl, pl].forEach(function(n) {
			n.addEventListener('focus', function() { self.editing = true; });
			n.addEventListener('change', function() { self.editing = true; });
		});
		var row = function(t, d, w) {
			return E('div', { 'class': 'cbi-value' }, [E('label', { 'class': 'cbi-value-title' }, t),
				E('div', { 'class': 'cbi-value-field' }, [w, d ? E('div', { 'class': 'cbi-value-description' }, d) : ''])]);
		};
		return E('div', { 'class': 'cbi-section' }, [
			E('h3', {}, 'Настройки'),
			row('Интерфейс WAN', 'Через него трафик уходит в интернет напрямую', wan),
			row('Строгий режим', 'Пока движок не работает, трафик в WAN стоит, а не идёт мимо обхода', strict),
			row('Хранить изученное на флеше', 'Иначе — в памяти, до перезагрузки', persist),
			row('Проверка загрузок', 'Нужен хотя бы один адрес проверки', watch),
			row('Адреса проверки', 'Не больше четырёх, по одному в строке, только https://', res),
			row('Предел сайтов', '0 — без предела, иначе не меньше 16', cl),
			row('Предел семейств', '0 — без предела, иначе не меньше 16', fl),
			row('Предел предсказаний', '0 — без предела, иначе не меньше 16', pl),
			E('button', {
				'class': 'cbi-button cbi-button-save',
				'click': function() {
					var list = res.value.split('\n').map(function(x) { return x.trim(); }).filter(Boolean);
					self.editing = false;
					return self.act(callSet(st.enabled, wan.value, strict.checked, persist.checked, watch.checked,
						+cl.value || 0, +fl.value || 0, +pl.value || 0, list), 'Настройки сохранены');
				}
			}, 'Сохранить')
		]);
	},

	handleSave: null,
	handleSaveApply: null,
	handleReset: null
});
