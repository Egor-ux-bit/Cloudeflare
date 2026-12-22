import { connect } from 'cloudflare:sockets';

const userID = '4a33dbd4-8377-401d-b4c4-a1f566d261ae';
const proxyIP = '104.16.132.229';

export default {
  async fetch(request) {
    try {
      const url = new URL(request.url);
      if (request.headers.get('Upgrade') === 'websocket') {
        return await handleWS(request);
      }
      if (url.pathname === '/' + userID) {
        const host = request.headers.get('Host');
        const ua = (request.headers.get('User-Agent') || '').toLowerCase();
        const isSub = url.searchParams.get('sub') === '1' ||
          ua.includes('happ') || ua.includes('clash') || ua.includes('mihomo') ||
          ua.includes('sing-box') || ua.includes('v2ray') || ua.includes('hiddify');

        if (isSub) {
          const link = 'vless://' + userID + '@' + proxyIP + ':443?encryption=none&security=tls&sni=' + host + '&type=ws&host=' + host + '&path=%2F%3Fed%3D2048#VPNavigator';
          return new Response(btoa(link), {
            headers: {
              'Content-Type': 'text/plain;charset=utf-8',
              'Profile-Title': 'base64:' + btoa('VPNavigator'),
              'Subscription-Userinfo': 'upload=0; download=0; total=0; expire=0'
            }
          });
        }
        return new Response(buildHTML(host), {
          headers: { 'Content-Type': 'text/html;charset=utf-8' }
        });
      }
      return new Response('Not Found', { status: 404 });
    } catch (e) {
      return new Response(String(e), { status: 500 });
    }
  }
};

async function handleWS(request) {
  const pair = new WebSocketPair();
  const client = pair[0];
  const ws = pair[1];
  ws.accept();
  let remote = null;
  const early = request.headers.get('sec-websocket-protocol') || '';

  const stream = new ReadableStream({
    start(ctrl) {
      ws.addEventListener('message', e => ctrl.enqueue(e.data));
      ws.addEventListener('close', () => ctrl.close());
      ws.addEventListener('error', e => ctrl.error(e));
      if (early) {
        try {
          const bin = atob(early.replace(/-/g, '+').replace(/_/g, '/'));
          ctrl.enqueue(Uint8Array.from(bin, c => c.charCodeAt(0)).buffer);
        } catch (e) {}
      }
    }
  });

  stream.pipeTo(new WritableStream({
    async write(chunk) {
      if (remote) {
        const w = remote.writable.getWriter();
        await w.write(chunk);
        w.releaseLock();
        return;
      }
      const h = parseVless(chunk);
      if (h.err) throw new Error(h.err);
      const respHead = new Uint8Array([h.ver, 0]);
      const payload = chunk.slice(h.idx);

      if (h.udp) {
        if (h.port !== 53) throw new Error('DNS only');
        handleDNS(ws, respHead, payload);
        return;
      }
      remote = await dialTCP(h.addr, h.port, payload, ws, respHead);
    }
  })).catch(() => {});

  return new Response(null, { status: 101, webSocket: client });
}

async function dialTCP(addr, port, data, ws, head) {
  let sock;
  try {
    sock = connect({ hostname: addr, port });
    const w = sock.writable.getWriter();
    await w.write(data);
    w.releaseLock();
  } catch (e) {
    sock = connect({ hostname: proxyIP, port });
    const w = sock.writable.getWriter();
    await w.write(data);
    w.releaseLock();
  }
  let first = true;
  sock.readable.pipeTo(new WritableStream({
    async write(chunk) {
      if (ws.readyState !== 1) return;
      if (first) {
        first = false;
        const out = new Uint8Array(head.length + chunk.byteLength);
        out.set(head, 0);
        out.set(new Uint8Array(chunk), head.length);
        ws.send(out);
      } else {
        ws.send(chunk);
      }
    }
  })).catch(() => {});
  return sock;
}

async function handleDNS(ws, head, data) {
  let first = true;
  for (let i = 0; i < data.byteLength;) {
    const len = new DataView(data.slice(i, i + 2).buffer).getUint16(0);
    const q = data.slice(i + 2, i + 2 + len);
    i += 2 + len;
    const r = await fetch('https://' + '1.1.1.1' + '/dns-query', {
      method: 'POST',
      headers: { 'content-type': 'application/dns-message' },
      body: q
    });
    const ans = await r.arrayBuffer();
    const sz = new Uint8Array([(ans.byteLength >> 8) & 255, ans.byteLength & 255]);
    if (ws.readyState === 1) {
      const part = new Uint8Array(ans);
      const out = first ? new Uint8Array([...head, ...sz, ...part]) : new Uint8Array([...sz, ...part]);
      first = false;
      ws.send(out);
    }
  }
}

function parseVless(buf) {
  if (buf.byteLength < 24) return { err: 'short' };
  const ver = new Uint8Array(buf.slice(0, 1))[0];
  const hex = Array.from(new Uint8Array(buf.slice(1, 17))).map(b => b.toString(16).padStart(2, '0')).join('');
  const uid = hex.slice(0,8) + '-' + hex.slice(8,12) + '-' + hex.slice(12,16) + '-' + hex.slice(16,20) + '-' + hex.slice(20);
  if (uid !== userID) return { err: 'uuid' };
  const opt = new Uint8Array(buf.slice(17, 18))[0];
  const cmd = new Uint8Array(buf.slice(18 + opt, 19 + opt))[0];
  const pIdx = 19 + opt;
  const port = new DataView(buf.slice(pIdx, pIdx + 2)).getUint16(0);
  const aType = new Uint8Array(buf.slice(pIdx + 2, pIdx + 3))[0];
  let idx = pIdx + 3;
  let addr = '';
  if (aType === 1) {
    addr = new Uint8Array(buf.slice(idx, idx + 4)).join('.');
    idx += 4;
  } else if (aType === 2) {
    const l = new Uint8Array(buf.slice(idx, idx + 1))[0];
    idx += 1;
    addr = new TextDecoder().decode(buf.slice(idx, idx + l));
    idx += l;
  } else if (aType === 3) {
    const dv = new DataView(buf.slice(idx, idx + 16));
    const v6 = [];
    for (let i = 0; i < 8; i++) v6.push(dv.getUint16(i * 2).toString(16));
    addr = v6.join(':');
    idx += 16;
  } else return { err: 'addr' };
  return { err: null, addr, port, idx, ver, udp: cmd === 2 };
}
function buildHTML(host) {
  const sub = 'https://' + host + '/' + userID + '?sub=1';
  const key = 'vless://' + userID + '@' + proxyIP + ':443?encryption=none&security=tls&sni=' + host + '&type=ws&host=' + host + '&path=%2F%3Fed%3D2048#VPNavigator';
  const cfg = JSON.stringify({ sub, key, uid: userID.slice(0, 18) + '...' });

  return '<!DOCTYPE html><html lang="ru"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>VPNavigator</title>' +
    '<style>*{box-sizing:border-box;margin:0;padding:0;font-family:system-ui,sans-serif}body{background:#0f1315;color:#f1f3f5;display:flex;justify-content:center;padding:20px 14px}' +
    '.w{width:100%;max-width:680px}.hd{display:flex;justify-content:space-between;align-items:center;margin-bottom:20px}.lg{display:flex;align-items:center;gap:10px;font-weight:700;font-size:19px}' +
    '.br{display:flex;align-items:center;gap:3px;height:22px}.br span{width:3px;background:#22b8cf;border-radius:2px}.hb{display:flex;gap:8px}' +
    '.ib{background:#161b1e;border:1px solid #262e33;color:#f1f3f5;width:38px;height:38px;border-radius:10px;cursor:pointer;font-size:16px}' +
    '.sg{display:grid;grid-template-columns:1fr 1fr;gap:10px;margin-bottom:18px}@media(max-width:520px){.sg{grid-template-columns:1fr}}' +
    '.sc{background:#161b1e;border:1px solid #262e33;border-radius:14px;padding:14px 16px;display:flex;align-items:center;gap:12px}' +
    '.si{width:36px;height:36px;border-radius:10px;display:flex;align-items:center;justify-content:center;font-size:16px}' +
    '.sl{font-size:11px;color:#868e96;text-transform:uppercase;margin-bottom:3px}.sv{font-size:14px;font-weight:600}' +
    '.mb{background:#161b1e;border:1px solid #262e33;border-radius:16px;padding:18px}.bt{display:flex;justify-content:space-between;align-items:center;margin-bottom:16px}' +
    '.tb{display:grid;grid-template-columns:repeat(4,1fr);gap:8px;margin-bottom:16px}@media(max-width:540px){.tb{grid-template-columns:repeat(2,1fr)}}' +
    '.t{background:#1c2226;border:1px solid #262e33;border-radius:12px;padding:12px;cursor:pointer;color:#f1f3f5;font-weight:600;font-size:13px;display:flex;align-items:center;justify-content:space-between;height:54px}' +
    '.t.act{background:rgba(34,184,207,.14);border-color:#22b8cf;color:#22b8cf}.st{background:#1c2226;border:1px solid #262e33;border-radius:13px;padding:15px;display:flex;gap:14px;margin-bottom:10px}' +
    '.ic{width:34px;height:34px;border-radius:50%;display:flex;align-items:center;justify-content:center;flex-shrink:0}.cy{background:rgba(34,184,207,.14);color:#22b8cf}.rd{background:rgba(250,82,82,.14);color:#fa5252}.gr{background:rgba(47,179,68,.14);color:#2fb344}' +
    '.sb h4{font-size:14px;margin-bottom:5px}.sb p{font-size:13px;color:#868e96;line-height:1.45}.ab{background:rgba(34,184,207,.14);border:1px solid rgba(34,184,207,.35);color:#22b8cf;padding:8px 14px;border-radius:9px;font-size:13px;font-weight:600;text-decoration:none;display:inline-block;margin-top:10px}' +
    '</style></head><body><div id="app"></div><script>' +
    'const C=' + cfg + ';let A="happ";' +
    'const D={happ:{s:"happ://add/"+C.sub,w:"",m:"",u:"Нажмите большую кнопку включения в центре для подключения к VPN."},' +
    'fl:{s:"clash://install-config?url="+encodeURIComponent(C.sub)+"&name=VPNavigator",w:"",m:"Скопируйте ссылку в правом верхнем углу и добавьте её в разделе Профили через + -> URL.",u:"Выберите профиль, нажмите кнопку включения и активируйте переключатель TUN."},' +
    'kl:{s:"clash://install-config?url="+encodeURIComponent(C.sub)+"&name=VPNavigator",w:"Удалите Clash Verge Rev перед установкой Koala Clash.",m:"Скопируйте ссылку вверху страницы и вставьте её через Добавить профиль.",u:"Выберите сервер внизу и нажмите большую кнопку по центру."},' +
    'pr:{s:"sing-box://import-remote-profile?url="+encodeURIComponent(C.sub)+"#VPNavigator",w:"Запустите программу от имени администратора.",m:"Скопируйте ссылку вверху страницы и добавьте в Профили -> +.",u:"Выберите подписку в Профилях, сервер в Прокси и включите TUN."}};' +
    'function R(){const d=D[A];document.getElementById("app").innerHTML=\'<div class="w"><div class="hd"><div class="lg"><div class="br"><span style="height:10px"></span><span style="height:18px"></span><span style="height:22px"></span><span style="height:14px"></span></div><span>VPNavigator</span></div><div class="hb"><button class="ib" onclick="navigator.clipboard.writeText(C.sub);alert(\\\'Подписка скопирована!\\\')">🔗</button><button class="ib" onclick="navigator.clipboard.writeText(C.key);alert(\\\'Ключ скопирован!\\\')">📋</button></div></div>\'+' +
    '\'<div class="sg"><div class="sc"><div class="si cy">👤</div><div><div class="sl">Имя пользователя</div><div class="sv">\'+C.uid+\'</div></div></div><div class="sc"><div class="si gr">✓</div><div><div class="sl">Статус</div><div class="sv" style="color:#2fb344">Активна</div></div></div><div class="sc"><div class="si" style="background:rgba(245,159,0,.14);color:#f59f00">📅</div><div><div class="sl">Истекает</div><div class="sv">Бессрочно</div></div></div><div class="sc"><div class="si cy">⇅</div><div><div class="sl">Трафик</div><div class="sv">Безлимит / ∞</div></div></div></div>\'+' +
    '\'<div class="mb"><div class="bt"><h3>Установка</h3></div><div class="tb">\'+["happ","fl","kl","pr"].map(k=>\'<button class="t \'+(A===k?"act":"")+\'" onclick="A=\\\'\'+k+\'\\\';R()">\'+({happ:"Happ",fl:"FlClashX",kl:"Koala Clash",pr:"Prizrak-Box"}[k])+\'</button>\').join("")+\'</div>\'+' +
    '(d.w?\'<div class="st"><div class="ic rd">⚙</div><div class="sb"><h4>Предупреждение</h4><p>\'+d.w+\'</p></div></div>\':"")+' +
    '\'<div class="st"><div class="ic cy">☁</div><div class="sb"><h4>Добавление подписки</h4><p>Нажмите кнопку ниже для автоматического импорта в приложение.</p><a class="ab" href="\'+d.s+\'">+ Добавить подписку</a></div></div>\'+' +
    '(d.m?\'<div class="st"><div class="ic cy">⚙</div><div class="sb"><h4>Если подписка не добавилась</h4><p>\'+d.m+\'</p></div></div>\':"")+' +
    '\'<div class="st"><div class="ic gr">✓</div><div class="sb"><h4>Подключение и использование</h4><p>\'+d.u+\'</p></div></div></div></div>\';}R();' +
    '</script></body></html>';
}
