function getToken() {
  return localStorage.getItem('alak_token') || '';
}
async function api(path) {
  const t = getToken();
  if (!t) return null;
  const r = await fetch(path, {headers:{Authorization:'Bearer '+t}});
  if (r.status === 401) { localStorage.removeItem('alak_token'); window.location.href = '/'; return null; }
  return r.json();
}
async function doLogin(userEl, passEl, errEl, cb) {
  const u = userEl.value, p = passEl.value;
  try {
    const isEmail = u.indexOf('@') > -1;
    const url = isEmail ? '/v1/auth/login' : '/v1/auth/token?username='+u+'&password='+p;
    const opts = isEmail ? {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({email:u,password:p})} : {method:'POST'};
    const r = await fetch(url, opts);
    if (!r.ok) throw new Error('Invalid credentials');
    const d = await r.json();
    localStorage.setItem('alak_token', d.access_token);
    if (errEl) errEl.style.display = 'none';
    if (cb) cb();
  } catch(e) {
    if (errEl) { errEl.style.display = 'block'; errEl.textContent = 'Login failed. Check credentials.'; }
  }
}
function logout() {
  localStorage.removeItem('alak_token');
  localStorage.removeItem('play_history');
  window.location.href = '/';
}
async function checkAuth() {
  const t = getToken();
  if (!t) return false;
  const r = await fetch('/v1/auth/me', {headers:{Authorization:'Bearer '+t}});
  return r.ok;
}
