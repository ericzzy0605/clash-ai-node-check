'use strict';
const fs = require('node:fs');
const path = require('node:path');
const net = require('node:net');
const crypto = require('node:crypto');
const { run, clean } = require('./system.cjs');

const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
const STATUSES = { reachable: '网页可达*', login: '登录页可达*', redirect: '登录/跳转待验证', partial: '页面响应·待确认', region: '地区限制', challenge: '需浏览器验证', denied: '访问被拒绝', timeout: '超时', network: '连接失败', unknown: '待确认', rate: '访问限流', auth: '需密钥（网络通）', service: '服务端异常' };
async function fetchViaProxy(url, context) {
  if (context.signal.aborted) return { code: 130, status: 0, body: '', headers: '', finalUrl: url };
  const headerFile = path.join(context.dir, 'headers-' + crypto.randomBytes(6).toString('hex'));
  const cookieFile = headerFile + '.cookies';
  try {
    const reply = await run(context.curl, ['-q', '--silent', '--show-error', '--location', '--max-redirs', '8',
      '--proto', '=https', '--proto-redir', '=https', '--connect-timeout', String(Math.min(5, context.timeout)),
      '--max-time', String(context.timeout), '--max-filesize', '2097152', '--proxy', 'http://127.0.0.1:' + context.port,
      ...(context.proxyAuth ? ['--proxy-user', 'check:' + context.proxyAuth] : []),
      '--noproxy', '', '--user-agent', UA, '--cookie', '', '--cookie-jar', cookieFile, '--header', 'Accept-Language: en-US,en;q=0.9',
      '--dump-header', headerFile, '--write-out', '\n__NODE_CHECK_META__%{http_code}|%{time_total}|%{url_effective}', url],
      { signal: context.signal, timeout: context.timeout * 1000 + 2000 });
    const marker = reply.stdout.lastIndexOf('\n__NODE_CHECK_META__');
    const parts = marker >= 0 ? reply.stdout.slice(marker + '\n__NODE_CHECK_META__'.length).split('|') : [];
    let headers = ''; try { headers = fs.readFileSync(headerFile, 'utf8'); } catch {}
    return { code: reply.code, status: Number(parts[0]) || 0, milliseconds: Math.round(Number(parts[1]) * 1000) || 0,
      finalUrl: parts.slice(2).join('|') || url, body: marker >= 0 ? reply.stdout.slice(0, marker) : '', headers };
  } finally { for (const file of [headerFile, cookieFile]) { try { fs.unlinkSync(file); } catch {} } }
}
function visibleText(html) {
  return html.replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, '').replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, '')
    .replace(/<[^>]*>/g, ' ').replace(/&(?:nbsp|#160);/g, ' ').replace(/\s+/g, ' ');
}
function googleCountry(html) {
  const m = html.match(/Country version:\s*<\/a>\s*([^<]+)/i)
    || visibleText(html).match(/Country version:\s*([^\n]{2,60}?)(?:Terms of Service|Effective|Last modified|About these|$)/i);
  return m ? clean(m[1].replace(/&amp;/g, '&').replace(/&#39;/g, "'").trim()) : '';
}
function classify(response, kind = 'web') {
  const { status, code, headers = '', body = '', finalUrl = '' } = response;
  let state;
  const text = kind === 'api' ? body : visibleText(body);
  const region = /(?:user location is not supported|not available in your (?:country|region)|not (?:currently )?supported in your (?:country|region)|unsupported (?:country|region)|country.{0,30}not supported)/i.test(text)
    || /\/(?:unsupported-country|not-available)(?:[/?#]|$)/i.test(finalUrl);
  if (code === 47 && status >= 300 && status < 400) state = 'redirect';
  else if ([63, 125].includes(code) && status >= 200 && status < 300) state = 'partial';
  else if (code !== 0) state = [28, 124].includes(code) ? 'timeout' : 'network';
  else if (region) state = 'region';
  else if (/cf-mitigated:\s*challenge/i.test(headers) || /<title>\s*(?:Just a moment|Attention Required)/i.test(body) || /challenge-platform/.test(body) && status === 403) state = 'challenge';
  else if (status === 429) state = 'rate';
  else if (status >= 500) state = 'service';
  else if (kind === 'api' && (status === 401 || (status === 400 || status === 403) && /(?:api.?key|authentication|unregistered callers|unauthenticated|missing.*credential)/i.test(body))) state = 'auth';
  else if (status === 403) state = 'denied';
  else if (kind === 'web' && status >= 200 && status < 300 && /<html\b|<!doctype\s+html/i.test(body)) state = /^https:\/\/(?:accounts|consent)\.google\.com\//i.test(finalUrl) ? 'login' : 'reachable';
  else state = 'unknown';
  return { state, label: STATUSES[state], http: status, milliseconds: response.milliseconds || 0 };
}
function summarizeService(web, api) {
  if (api.state === 'region' && web.state !== 'region') return web.label + ' / API地区限制';
  return web.label;
}
function parseTrace(body) { return Object.fromEntries(body.split(/\r?\n/).filter(x => x.includes('=')).map(x => [x.slice(0, x.indexOf('=')), x.slice(x.indexOf('=') + 1)])); }
function regionName(code) {
  try { return new Intl.DisplayNames(['zh-CN'], { type: 'region' }).of(code.toUpperCase()); } catch { return code || '未知'; }
}
async function checkNode(context, request = fetchViaProxy) {
  const detailed = !!context.details;
  let requestCount = 0;
  const fetch = url => { requestCount++; return request(url, context); };
  const traceResponse = await fetch('https://www.cloudflare.com/cdn-cgi/trace');
  const trace = traceResponse.code === 0 && traceResponse.status === 200 ? parseTrace(traceResponse.body) : {};
  const cf = { ip: net.isIP(trace.ip || '') ? trace.ip : '', country: /^[A-Z]{2}$/.test(trace.loc || '') ? trace.loc : '' };
  let geo = {}, geoSource = '';
  if (detailed) {
    const geoResponse = await fetch('https://ipwho.is/'); geoSource = 'ipwho.is';
    try { if (geoResponse.code === 0 && geoResponse.status === 200) geo = JSON.parse(geoResponse.body); } catch {}
  }
  if ((detailed || !cf.ip || !cf.country) && (!net.isIP(geo.ip || '') || geo.success !== true)) {
    const fallback = await fetch('https://ipinfo.io/json');
    try { if (fallback.code === 0 && fallback.status === 200) {
      const data = JSON.parse(fallback.body);
      if (net.isIP(data.ip || '')) { geo = { success: true, ip: data.ip, country_code: data.country, city: data.city, connection: { isp: data.org } }; geoSource = 'ipinfo.io'; }
    } } catch {}
  }
  const ipGeo = { ip: geo.success === true && net.isIP(geo.ip || '') ? geo.ip : '', country: /^[A-Z]{2}$/.test(geo.country_code || '') ? geo.country_code : '',
    city: clean(geo.city || ''), asn: clean(geo.connection?.asn || ''), isp: clean(geo.connection?.isp || ''), source: geoSource };
  let google = '';
  if (detailed) {
    const policy = await fetch('https://policies.google.com/terms?hl=en');
    google = policy.code === 0 && policy.status === 200 ? googleCountry(policy.body) : '';
  }
  const unchecked = () => ({ state: 'not_checked', label: '未检测（快速模式）', http: null, milliseconds: 0 });
  const geminiWeb = classify(await fetch('https://gemini.google.com/app'));
  const geminiApi = detailed ? classify(await fetch('https://generativelanguage.googleapis.com/v1beta/models'), 'api') : unchecked();
  const claudeWeb = classify(await fetch('https://claude.ai/login'));
  const claudeApi = detailed ? classify(await fetch('https://api.anthropic.com/v1/models'), 'api') : unchecked();
  const country = cf.country || ipGeo.country;
  const notes = [];
  if (cf.ip && ipGeo.ip && cf.ip !== ipGeo.ip) notes.push('不同网站出口IP不同，可能存在分流或轮换');
  if (cf.country && ipGeo.country && cf.country !== ipGeo.country) notes.push('地区来源不一致：Cloudflare ' + cf.country + ' / IP数据库 ' + ipGeo.country);
  if (!cf.ip && !ipGeo.ip) notes.push('未取得出口IP，不能仅据此认定节点离线');
  return { ip: cf.ip || ipGeo.ip || '', country, countryName: regionName(country), cloudflare: cf, ipDatabase: ipGeo,
    googleCountry: google || (detailed ? '未识别' : '未检测（快速模式）'), gemini: { web: geminiWeb, api: geminiApi, label: summarizeService(geminiWeb, geminiApi) },
    claude: { web: claudeWeb, api: claudeApi, label: summarizeService(claudeWeb, claudeApi) }, notes,
    checkedAt: new Date().toISOString(), mode: detailed ? 'detailed' : 'quick', requestCount, modelVerified: false };
}
module.exports = { classify, googleCountry, parseTrace, checkNode, regionName, summarizeService, fetchViaProxy };
