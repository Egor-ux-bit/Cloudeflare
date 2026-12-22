import { connect } from 'cloudflare:sockets';

const userID = '4a33dbd4-8377-401d-b4c4-a1f566d261ae';
const proxyIP = '104.16.132.229';

export default {
  async fetch(request) {
    try {
      const url = new URL(request.url);
      if (request.headers.get('Upgrade') === 'websocket') {
        return await vlessOverWSHandler(request);
      }

      if (url.pathname === `/${userID}`) {
        const hostName = request.headers.get('Host');
        const ua = (request.headers.get('User-Agent') || '').toLowerCase();
        const isSub = url.searchParams.get('sub') === '1' ||
          ua.includes('happ') || ua.includes('clash') || ua.includes('mihomo') ||
          ua.includes('sing-box') || ua.includes('v2ray') || ua.includes('hiddify');

        if (isSub) {
          const vlessLink = `vless://${userID}@${proxyIP}:443?encryption=none&security=tls&sni=${hostName}&type=ws&host=${hostName}&path=%2F%3Fed%3D2048#VPNavigator`;
          return new Response(btoa(vlessLink), {
            status: 200,
            headers: {
              'Content-Type': 'text/plain;charset=utf-8',
              'Profile-Title': 'base64:' + btoa('VPNavigator'),
              'Subscription-Userinfo': 'upload=0; download=0; total=0; expire=0'
            }
          });
        }

        const html = getPageHTML(userID, hostName);
        return new Response(html, {
          status: 200,
          headers: { 'Content-Type': 'text/html;charset=utf-8' }
        });
      }

      return new Response('Not Found', { status: 404 });
    } catch (err) {
      return new Response(err.toString(), { status: 500 });
    }
  }
};

async function vlessOverWSHandler(request) {
  const webSocketPair = new WebSocketPair();
  const [client, webSocket] = Object.values(webSocketPair);
  webSocket.accept();
  let remoteSocket = null;
  let isDns = false;
  const earlyDataHeader = request.headers.get('sec-websocket-protocol') || '';
  const readable = new ReadableStream({
    start(controller) {
      webSocket.addEventListener('message', (e) => controller.enqueue(e.data));
      webSocket.addEventListener('close', () => controller.close());
      webSocket.addEventListener('error', (err) => controller.error(err));
      if (earlyDataHeader) {
        try {
          const bin = atob(earlyDataHeader.replace(/-/g, '+').replace(/_/g, '/'));
          controller.enqueue(Uint8Array.from(bin, (c) => c.charCodeAt(0)).buffer);
        } catch {}
      }
    }
  });

  readable.pipeTo(new WritableStream({
    async write(chunk) {
      if (isDns) return;
      if (remoteSocket) {
        const w = remoteSocket.writable.getWriter();
        await w.write(chunk);
        w.releaseLock();
        return;
      }
      const res = processVlessHeader(chunk, userID);
      if (res.hasError) throw new Error(res.message);
      const vlessResp = new Uint8Array([res.vlessVersion[0], 0]);
      const rawData = chunk.slice(res.rawDataIndex);

      if (res.isUDP) {
        if (res.portRemote !== 53) throw new Error('UDP only 53');
        isDns = true;
        handleUDP(webSocket, vlessResp, rawData);
        return;
      }
      remoteSocket = await connectTCP(res.addressRemote, res.portRemote, rawData, webSocket, vlessResp);
    }
  })).catch(() => {});

  return new Response(null, { status: 101, webSocket: client });
}

async function connectTCP(address, port, rawData, webSocket, vlessResp) {
  let sock;
  try {
    sock = connect({ hostname: address, port });
    const w = sock.writable.getWriter();
    await w.write(rawData);
    w.releaseLock();
  } catch {
    sock = connect({ hostname: proxyIP, port });
    const w = sock.writable.getWriter();
    await w.write(rawData);
    w.releaseLock();
  }
  let sent = false;
  sock.readable.pipeTo(new WritableStream({
    async write(chunk) {
      if (webSocket.readyState !== 1) return;
      if (!sent) {
        sent = true;
        const out = new Uint8Array(vlessResp.length + chunk.byteLength);
        out.set(vlessResp, 0);
        out.set(new Uint8Array(chunk), vlessResp.length);
        webSocket.send(out);
      } else {
        webSocket.send(chunk);
      }
    }
  })).catch(() => {});
  return sock;
}

async function handleUDP(webSocket, vlessResp, rawData) {
  let sent = false;
  for (let i = 0; i < rawData.byteLength;) {
    const len = new DataView(rawData.slice(i, i + 2).buffer).getUint16(0);
    const query = rawData.slice(i + 2, i + 2 + len);
    i += 2 + len;
    const resp = await fetch('https://' + '1.1.1.1' + '/dns-query', {
      method: 'POST',
      headers: { 'content-type': 'application/dns-message' },
      body: query
    });
    const ans = await resp.arrayBuffer();
    const sz = new Uint8Array([(ans.byteLength >> 8) & 0xff, ans.byteLength & 0xff]);
    if (webSocket.readyState === 1) {
      const out = sent
        ? new Uint8Array([...sz, ...new Uint8Array(ans)])
        : new Uint8Array([...vlessResp, ...sz, ...new Uint8Array(ans)]);
      sent = true;
      webSocket.send(out);
    }
  }
}

function processVlessHeader(buf, uid) {
  if (buf.byteLength < 24) return { hasError: true, message: 'short' };
  const ver = new Uint8Array(buf.slice(0, 1));
  const hex = Array.from(new Uint8Array(buf.slice(1, 17))).map(b => b.toString(16).padStart(2, '0')).join('');
  const formatted = `${hex.slice(0,8)}-${hex.slice(8,12)}-${hex.slice(12,16)}-${hex.slice(16,20)}-${hex.slice(20)}`;
  if (formatted !== uid) return { hasError: true, message: 'uuid' };
  const optLen = new Uint8Array(buf.slice(17, 18))[0];
  const cmd = new Uint8Array(buf.slice(18 + optLen, 19 + optLen))[0];
  const pIdx = 19 + optLen;
  const port = new DataView(buf.slice(pIdx, pIdx + 2)).getUint16(0);
  let aIdx = pIdx + 2;
  const aType = new Uint8Array(buf.slice(aIdx, aIdx + 1))[0];
  let vIdx = aIdx + 1;
  let addr = '';
  if (aType === 1) {
    addr = new Uint8Array(buf.slice(vIdx, vIdx + 4)).join('.');
    vIdx += 4;
  } else if (aType === 2) {
    const l = new Uint8Array(buf.slice(vIdx, vIdx + 1))[0];
    vIdx += 1;
    addr = new TextDecoder().decode(buf.slice(vIdx, vIdx + l));
    vIdx += l;
  } else if (aType === 3) {
    const dv = new DataView(buf.slice(vIdx, vIdx + 16));
    const v6 = [];
    for (let i = 0; i < 8; i++) v6.push(dv.getUint16(i * 2).toString(16));
    addr = v6.join(':');
    vIdx += 16;
  } else return { hasError: true, message: 'addr' };
  return { hasError: false, addressRemote: addr, portRemote: port, rawDataIndex: vIdx, vlessVersion: ver, isUDP: cmd === 2 };
}
function getPageHTML(uid, host) {
  const sub = 'https://' + host + '/' + uid + '?sub=1';
  const key = 'vless://' + uid + '@' + proxyIP + ':443?encryption=none&security=tls&sni=' + host + '&type=ws&host=' + host + '&path=%2F%3Fed%3D2048#VPNavigator';
  const lt = '\x3c';
  const gt = '\x3e';

  return [
    lt + '!DOCTYPE html' + gt,
    lt + 'html lang="ru"' + gt + lt + 'head' + gt,
    lt + 'meta charset="UTF-8"' + gt,
    lt + 'meta name="viewport" content="width=device-width,initial-scale=1"' + gt,
    lt + 'title' + gt + 'VPNavigator - Подписка' + lt + '/title' + gt,
    lt + 'style' + gt,
    '*{box-sizing:border-box;margin:0;padding:0;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif}',
    'body{background:#0f1315;color:#f1f3f5;display:flex;justify-content:center;padding:20px 14px 48px}',
    '.w{width:100%;max-width:680px}.hd{display:flex;justify-content:space-between;align-items:center;margin-bottom:20px}',
    '.lg{display:flex;align-items:center;gap:10px;font-weight:700;font-size:19px}',
    '.br{display:flex;align-items:center;gap:3px;height:22px}.br span{width:3px;background:#22b8cf;border-radius:2px}',
    '.hb{display:flex;gap:8px}.ib{background:#161b1e;border:1px solid #262e33;color:#f1f3f5;width:38px;height:38px;border-radius:10px;cursor:pointer;font-size:16px}',
    '.ib:hover{border-color:#22b8cf;color:#22b8cf}',
    '.sg{display:grid;grid-template-columns:1fr 1fr;gap:10px;margin-bottom:18px}@media(max-width:520px){.sg{grid-template-columns:1fr}}',
    '.sc{background:#161b1e;border:1px solid #262e33;border-radius:14px;padding:14px 16px;display:flex;align-items:center;gap:12px}',
    '.si{width:36px;height:36px;border-radius:10px;display:flex;align-items:center;justify-content:center;flex-shrink:0;font-size:16px}',
    '.sl{font-size:11px;color:#868e96;text-transform:uppercase;margin-bottom:3px}.sv{font-size:14px;font-weight:600}',
    '.mb{background:#161b1e;border:1px solid #262e33;border-radius:16px;padding:18px}',
    '.bt{display:flex;justify-content:space-between;align-items:center;margin-bottom:16px}.tt{font-size:17px;font-weight:700}',
    '.os{background:#1c2226;border:1px solid #262e33;color:#f1f3f5;padding:7px 12px;border-radius:9px;font-size:13px}',
    '.tb{display:grid;grid-template-columns:repeat(4,1fr);gap:8px;margin-bottom:16px}@media(max-width:540px){.tb{grid-template-columns:repeat(2,1fr)}}',
    '.t{background:#1c2226;border:1px solid #262e33;border-radius:12px;padding:12px;cursor:pointer;position:relative;text-align:left;color:#f1f3f5;font-weight:600;font-size:13px;display:flex;align-items:center;justify-content:space-between;height:54px;overflow:hidden}',
    '.t::before{content:"";position:absolute;top:8px;left:8px;width:5px;height:5px;border-radius:50%;background:#f59f00}',
    '.t.act{background:rgba(34,184,207,.14);border-color:#22b8cf;color:#22b8cf}.t.act::before{background:#22b8cf}',
    '.bg{font-size:26px;font-weight:800;opacity:.15}',
    '.st{background:#1c2226;border:1px solid #262e33;border-radius:13px;padding:15px;display:flex;gap:14px;margin-bottom:10px}',
    '.ic{width:34px;height:34px;border-radius:50%;display:flex;align-items:center;justify-content:center;flex-shrink:0;font-size:15px}',
    '.cy{background:rgba(34,184,207,.14);color:#22b8cf}.rd{background:rgba(250,82,82,.14);color:#fa5252}.gr{background:rgba(47,179,68,.14);color:#2fb344}',
    '.sb h4{font-size:14px;font-weight:600;margin-bottom:5px}.sb p{font-size:13px;color:#868e96;line-height:1.45}',
    '.rw{display:flex;flex-wrap:wrap;gap:8px;margin-top:11px}',
    '.ab{background:rgba(34,184,207,.14);border:1px solid rgba(34,184,207,.35);color:#22b8cf;padding:8px 14px;border-radius:9px;font-size:13px;font-weight:600;text-decoration:none;display:inline-flex;align-items:center;gap:6px;cursor:pointer}',
    '.ts{position:fixed;bottom:20px;left:50%;transform:translateX(-50%);background:#22b8cf;color:#0b1012;padding:10px 18px;border-radius:10px;font-size:13px;font-weight:600;opacity:0;pointer-events:none;transition:.25s}.ts.sh{opacity:1}',
    lt + '/style' + gt + lt + '/head' + gt + lt + 'body' + gt,
    lt + 'div class="w"' + gt,
    lt + 'div class="hd"' + gt + lt + 'div class="lg"' + gt + lt + 'div class="br"' + gt + lt + 'span style="height:10px"' + gt + lt + '/span' + gt + lt + 'span style="height:18px"' + gt + lt + '/span' + gt + lt + 'span style="height:22px"' + gt + lt + '/span' + gt + lt + 'span style="height:14px"' + gt + lt + '/span' + gt + lt + 'span style="height:9px"' + gt + lt + '/span' + gt + lt + '/div' + gt + lt + 'span' + gt + 'VPNavigator' + lt + '/span' + gt + lt + '/div' + gt,
    lt + 'div class="hb"' + gt + lt + 'button class="ib" onclick="cp(\'' + sub + '\',\'Ссылка подписки скопирована!\')" title="Подписка"' + gt + '🔗' + lt + '/button' + gt + lt + 'button class="ib" onclick="cp(\'' + key + '\',\'Ключ VLESS скопирован!\')" title="Ключ"' + gt + '📋' + lt + '/button' + gt + lt + '/div' + gt + lt + '/div' + gt,
    lt + 'div class="sg"' + gt,
    lt + 'div class="sc"' + gt + lt + 'div class="si cy"' + gt + '👤' + lt + '/div' + gt + lt + 'div' + gt + lt + 'div class="sl"' + gt + 'Имя пользователя' + lt + '/div' + gt + lt + 'div class="sv"' + gt + uid.slice(0, 18) + '...' + lt + '/div' + gt + lt + '/div' + gt + lt + '/div' + gt,
    lt + 'div class="sc"' + gt + lt + 'div class="si gr"' + gt + '✓' + lt + '/div' + gt + lt + 'div' + gt + lt + 'div class="sl"' + gt + 'Статус' + lt + '/div' + gt + lt + 'div class="sv" style="color:#2fb344"' + gt + 'Активна' + lt + '/div' + gt + lt + '/div' + gt + lt + '/div' + gt,
    lt + 'div class="sc"' + gt + lt + 'div class="si" style="background:rgba(245,159,0,.14);color:#f59f00"' + gt + '📅' + lt + '/div' + gt + lt + 'div' + gt + lt + 'div class="sl"' + gt + 'Истекает' + lt + '/div' + gt + lt + 'div class="sv"' + gt + 'Бессрочно' + lt + '/div' + gt + lt + '/div' + gt + lt + '/div' + gt,
    lt + 'div class="sc"' + gt + lt + 'div class="si cy"' + gt + '⇅' + lt + '/div' + gt + lt + 'div' + gt + lt + 'div class="sl"' + gt + 'Трафик' + lt + '/div' + gt + lt + 'div class="sv"' + gt + 'Безлимит / ∞' + lt + '/div' + gt + lt + '/div' + gt + lt + '/div' + gt + lt + '/div' + gt,
    lt + 'div class="mb"' + gt + lt + 'div class="bt"' + gt + lt + 'div class="tt"' + gt + 'Установка' + lt + '/div' + gt + lt + 'select class="os" id="os" onchange="rn()"' + gt + lt + 'option value="win"' + gt + '⊞ Windows' + lt + '/option' + gt + lt + 'option value="and"' + gt + '🤖 Android' + lt + '/option' + gt + lt + 'option value="ios"' + gt + ' iOS / macOS' + lt + '/option' + gt + lt + '/select' + gt + lt + '/div' + gt,
    lt + 'div class="tb"' + gt,
    lt + 'button class="t act" onclick="sa(\'happ\',this)"' + gt + lt + 'span' + gt + 'Happ' + lt + '/span' + gt + lt + 'span class="bg"' + gt + 'H' + lt + '/span' + gt + lt + '/button' + gt,
    lt + 'button class="t" onclick="sa(\'fl\',this)"' + gt + lt + 'span' + gt + 'FlClashX' + lt + '/span' + gt + lt + 'span class="bg"' + gt + 'X' + lt + '/span' + gt + lt + '/button' + gt,
    lt + 'button class="t" onclick="sa(\'kl\',this)"' + gt + lt + 'span' + gt + 'Koala Clash' + lt + '/span' + gt + lt + 'span class="bg"' + gt + '🐨' + lt + '/span' + gt + lt + '/button' + gt,
    lt + 'button class="t" onclick="sa(\'pr\',this)"' + gt + lt + 'span' + gt + 'Prizrak-Box' + lt + '/span' + gt + lt + 'span class="bg"' + gt + '👻' + lt + '/span' + gt + lt + '/button' + gt + lt + '/div' + gt,
    lt + 'div id="sc"' + gt + lt + '/div' + gt + lt + '/div' + gt + lt + '/div' + gt + lt + 'div class="ts" id="ts"' + gt + 'Скопировано' + lt + '/div' + gt,
    lt + 'script' + gt,
    'var S="' + sub + '",E=encodeURIComponent(S),A="happ",L="' + lt + '",G="' + gt + '";',
    'var D={happ:{s:"happ://add/"+S,w:"",m:"",u:"В главном разделе нажмите большую кнопку включения в центре для подключения к VPN."},fl:{s:"clash://install-config?url="+E+"&name=VPNavigator",w:"",m:"Если подписка не добавилась автоматически, скопируйте ссылку в правом верхнем углу и добавьте её в разделе Профили через + -> URL.",u:"Выберите профиль, нажмите кнопку включения и активируйте переключатель TUN."},kl:{s:"clash://install-config?url="+E+"&name=VPNavigator",w:"Если вы ранее использовали Clash Verge Rev, удалите его перед установкой Koala Clash.",m:"Скопируйте ссылку вверху страницы, нажмите Добавить профиль и вставьте её в текстовое поле.",u:"Выберите сервер внизу главной страницы и нажмите большую кнопку по центру."},pr:{s:"sing-box://import-remote-profile?url="+E+"#VPNavigator",w:"Запустите программу от имени администратора.",m:"Скопируйте ссылку вверху страницы, перейдите в Профили -> + и вставьте ссылку.",u:"Выберите подписку в Профилях, сервер в Прокси и включите переключатель TUN."}};',
    'function sa(a,e){A=a;document.querySelectorAll(".t").forEach(function(x){x.classList.remove("act")});e.classList.add("act");rn()}',
    'function rn(){var d=D[A],h="";if(d.w)h+=L+"div class=st"+G+L+"div class=\'ic rd\'"+G+"⚙"+L+"/div"+G+L+"div class=sb"+G+L+"h4"+G+"Предупреждение"+L+"/h4"+G+L+"p"+G+d.w+L+"/p"+G+L+"/div"+G+L+"/div"+G;h+=L+"div class=st"+G+L+"div class=\'ic cy\'"+G+"☁"+L+"/div"+G+L+"div class=sb"+G+L+"h4"+G+"Добавление подписки"+L+"/h4"+G+L+"p"+G+"Нажмите кнопку ниже — приложение откроется, и подписка добавится автоматически."+L+"/p"+G+L+"div class=rw"+G+L+"a class=ab href=\'"+d.s+"\'"+G+"+ Добавить подписку"+L+"/a"+G+L+"/div"+G+L+"/div"+G+L+"/div"+G;if(d.m)h+=L+"div class=st"+G+L+"div class=\'ic cy\'"+G+"⚙"+L+"/div"+G+L+"div class=sb"+G+L+"h4"+G+"Если подписка не добавилась"+L+"/h4"+G+L+"p"+G+d.m+L+"/p"+G+L+"/div"+G+L+"/div"+G;h+=L+"div class=st"+G+L+"div class=\'ic gr\'"+G+"✓"+L+"/div"+G+L+"div class=sb"+G+L+"h4"+G+"Подключение и использование"+L+"/h4"+G+L+"p"+G+d.u+L+"/p"+G+L+"/div"+G+L+"/div"+G;document.getElementById("sc").innerHTML=h}',
    'function cp(x,m){navigator.clipboard.writeText(x);var t=document.getElementById("ts");t.textContent=m;t.classList.add("sh");setTimeout(function(){t.classList.remove("sh")},2200)}',
    'rn();',
    lt + '/script' + gt + lt + '/body' + gt + lt + '/html' + gt
  ].join('');
}
