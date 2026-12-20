// Model selection and account UI for the browser. With backend model storage enabled,
// only provider/model metadata is kept here: the API key is encrypted and saved server-side
// and restored for the signed-in account. Legacy backends without accounts keep working.
let selection = { source: 'rules' };
let savedModel = null; // { provider, model, active, updatedAt, baseUrl? } — never contains an API key
export const modelSource = () => selection.source;

let authState = { mode: 'legacy', authAvailable: false, authenticated: false, user: null };
let lastStatusInfo = null;
let ui = null;

const personalTransport = () => location.protocol === 'https:' ||
  (location.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(location.hostname));
const providerAvailable = (info, id) => Boolean(info?.providers?.some(p => p.id === id));
const label = { rules: '模型：规则', personal: '模型：个人', server: '模型：本机' };
const normalizeBaseUrl = value => {
  const text = String(value ?? '').trim()
    .replace(/\/+$/, '')
    .replace(/\/chat\/completions$/i, '')
    .replace(/\/+$/, '');
  try {
    const url = new URL(text);
    if (!url.username && !url.password && !url.search && !url.hash) {
      return url.origin + url.pathname.replace(/\/+$/, '');
    }
  } catch { /* fall back to textual comparison; the backend validates the endpoint */ }
  return text;
};

const AUTH_ERRORS = {
  INVALID_CREDENTIALS: '用户名或密码错误。',
  USERNAME_TAKEN: '用户名已存在，请直接登录或换一个。',
  WEAK_PASSWORD: '密码至少10位（最多128位）。',
  INVALID_USERNAME: '用户名需为 3–32 位字母、数字、点、下划线或连字符，且以字母或数字开头。',
  REGISTRATION_CLOSED: '当前实例的账号注册名额已满。',
  AUTH_RATE_LIMITED: '登录尝试过多，请稍后再试。',
  TOO_MANY_REQUESTS: '请求过于频繁，请稍后再试。',
  HTTPS_REQUIRED: '登录与注册仅支持可信 HTTPS 入口，请通过 HTTPS 地址访问。',
  AUTH_STORAGE_UNAVAILABLE: '账号服务暂不可用，请稍后重试。',
  AUTH_REQUIRED: '请先登录账号。',
};

function cleanUser(user) {
  if (!user || typeof user !== 'object' || typeof user.username !== 'string') return null;
  const username = user.username.trim();
  if (!username) return null;
  return { id: user.id == null ? null : user.id, username };
}

function authErrorMessage(err) {
  const code = typeof err?.code === 'string' ? err.code : '';
  if (AUTH_ERRORS[code]) return AUTH_ERRORS[code];
  const raw = typeof err?.message === 'string' ? err.message : '';
  const rawCode = Object.hasOwn(AUTH_ERRORS, raw) ? raw : '';
  if (rawCode) return AUTH_ERRORS[rawCode];
  if (raw && /[\u4e00-\u9fff]/.test(raw)) return raw;
  return '操作未完成，请稍后重试。';
}

export function setAuthPending() {
  authState = { mode: 'pending', authAvailable: false, authenticated: false, user: null };
  ui?.applyAuthSession();
}

export function setAuthSession(session = {}) {
  const mode = session?.mode === 'account' || session?.mode === 'restricted' ? session.mode : 'legacy';
  const authAvailable = mode === 'account' && session?.authAvailable === true;
  const user = mode === 'account' ? cleanUser(session?.user) : null;
  authState = { mode, authAvailable, authenticated: Boolean(user), user };
  ui?.applyAuthSession();
}

export function openAccountDialog() {
  return ui?.openAccountDialog();
}

async function postModel(path, body, ai, signal) {
  if (ai.source === 'personal' && !personalTransport()) throw new Error('个人 Key 仅支持可信 HTTPS 或本机回环地址。');
  return fetch(path, { method: 'POST', headers: { 'content-type': 'application/json' },
    mode: 'same-origin', redirect: 'error', cache: 'no-store', body: JSON.stringify({ ...body, ai }), signal });
}

export function modelPost(path, body, signal) {
  return postModel(path, body, selection, signal);
}

export function modelStream(path, body) {
  const events = new EventTarget();
  const controller = new AbortController();
  events.close = () => controller.abort();
  (async () => {
    try {
      const res = await modelPost(path, body, controller.signal);
      if (!res.ok) {
        const data = await res.json().catch(() => ({}));
        events.dispatchEvent(new MessageEvent('failure', { data: JSON.stringify({ error: data.error || '请求失败' }) }));
        return;
      }
      if (!res.headers.get('content-type')?.includes('text/event-stream')) throw new Error('Invalid stream');
      const reader = res.body.pipeThrough(new TextDecoderStream()).getReader();
      let buffer = '';
      try {
        while (!controller.signal.aborted) {
          const { value, done } = await reader.read();
          if (done) break;
          buffer += value;
          if (buffer.length > 1024 * 1024) throw new Error('Frame too large');
          let boundary;
          while (!controller.signal.aborted && (boundary = /\r?\n\r?\n/.exec(buffer))) {
            const lines = buffer.slice(0, boundary.index).split(/\r?\n/);
            buffer = buffer.slice(boundary.index + boundary[0].length);
            const name = lines.find(line => line.startsWith('event:'))?.slice(6).trim();
            const data = lines.filter(line => line.startsWith('data:')).map(line => line.slice(5).replace(/^ /, '')).join('\n');
            if (name) events.dispatchEvent(new MessageEvent(name, { data }));
          }
        }
      } finally { reader.releaseLock(); }
    } catch { /* 断流统一交给调用方显示 */ }
    if (!controller.signal.aborted) events.onerror?.();
  })();
  return events;
}

export function bindModelSettings() {
  const dialog = document.querySelector('#model-dialog');
  const form = dialog.querySelector('form');
  const { source, provider, model } = form.elements;
  const key = dialog.querySelector('#model-key');
  const open = document.querySelector('#model-open');
  const authOpen = document.querySelector('#auth-open');
  const apply = form.querySelector('[type=submit]');
  const fields = dialog.querySelector('#model-personal');
  const baseWrap = dialog.querySelector('#model-base-wrap');
  const baseInput = dialog.querySelector('#model-base-url');
  const status = dialog.querySelector('[role=status]');
  const test = dialog.querySelector('#model-test');
  const reset = dialog.querySelector('#model-reset');
  const sharedNote = dialog.querySelector('#model-scope');
  const accountSection = dialog.querySelector('#account-section');
  const accountForm = dialog.querySelector('#account-form');
  const usernameInput = dialog.querySelector('#auth-username');
  const passwordInput = dialog.querySelector('#auth-password');
  const loginBtn = dialog.querySelector('#auth-login');
  const registerBtn = dialog.querySelector('#auth-register');
  const logoutBtn = dialog.querySelector('#auth-logout');
  const authSummary = dialog.querySelector('#auth-summary');
  const authHelp = dialog.querySelector('#auth-help');
  const authStatus = dialog.querySelector('#auth-status');
  let persistent = false;
  let authBusy = false;
  let revision = 0, connectionTest;
  let statusSeq = 0;

  const personalAllowed = () => {
    if (authState.mode === 'legacy') return true;
    if (authState.mode !== 'account') return false;
    return authState.authAvailable && authState.authenticated && Boolean(authState.user);
  };
  const accountRestrictionNote = () => {
    if (authState.mode === 'pending') return '正在检查账号登录状态…';
    if (authState.mode === 'restricted') return '当前入口不是 HTTPS，个人 API Key 已停用；请通过 HTTPS 入口登录或注册后再使用。';
    if (authState.mode === 'account' && !authState.authenticated) return '请先登录账号后再使用个人 API Key；当前仅可使用规则模式。';
    return '当前入口无法使用个人 API Key。';
  };

  const renderChoice = () => {
    open.textContent = label[selection.source] || label.rules;
    open.title = persistent && savedModel
      ? (savedModel.provider === 'custom' ? '自定义接口配置已由后端加密保存' : '模型配置已由后端加密保存')
      : '';
  };
  const isCustomProvider = () => provider.value === 'custom';
  const savedUsable = model => Boolean(model)
    && (model.provider !== 'custom' || (typeof model.baseUrl === 'string' && Boolean(model.baseUrl.trim()) && typeof model.model === 'string' && Boolean(model.model.trim())));
  const sameSavedProvider = () => Boolean(savedModel && savedModel.provider === provider.value);
  const sameSavedBase = () => Boolean(savedModel && savedModel.provider === 'custom' && isCustomProvider()
    && typeof savedModel.baseUrl === 'string' && savedModel.baseUrl
    && normalizeBaseUrl(savedModel.baseUrl) === normalizeBaseUrl(baseInput.value));
  const sameSavedCustomDraft = () => sameSavedBase() && savedModel.model === model.value.trim();
  const usesSavedKey = () => {
    if (selection.source !== 'personal' || selection.provider !== provider.value || !selection.apiKey) return false;
    if (provider.value === 'custom') {
      return Boolean(baseInput.value.trim()) && normalizeBaseUrl(selection.baseUrl) === normalizeBaseUrl(baseInput.value);
    }
    return true;
  };
  const update = () => {
    fields.hidden = fields.disabled = source.value !== 'personal';
    const custom = isCustomProvider();
    const showBase = custom && source.value === 'personal';
    if (baseWrap) baseWrap.hidden = !showBase;
    if (baseInput) {
      baseInput.hidden = !showBase;
      baseInput.disabled = !showBase;
      if (!custom) baseInput.value = '';
    }
    model.placeholder = custom ? '输入模型名（例如 gpt-4o-mini）' : '';
    if (persistent) {
      if (custom) {
        key.placeholder = sameSavedCustomDraft()
          ? '已保存在后端；留空沿用，填写可更换'
          : savedModel && savedModel.provider === 'custom'
            ? '已保存在后端；更换接口地址或模型后请重新填写 Key'
            : '输入该接口的 API Key（将由后端加密保存）';
      } else {
        key.placeholder = sameSavedProvider() ? '已保存在后端；留空沿用，填写可更换' : '输入你自己的 API Key（将由后端加密保存）';
      }
    } else {
      key.placeholder = usesSavedKey()
        ? (custom ? '留空沿用此接口的 Key' : '留空沿用此供应商的 Key')
        : '输入你自己的 Key';
    }
  };
  const select = cfg => { selection = cfg; renderChoice(); };

  function renderAccount() {
    const mode = authState.mode;
    const isAccount = mode === 'account';
    const loggedIn = isAccount && authState.authenticated && Boolean(authState.user);
    const canUseForm = isAccount && authState.authAvailable && !loggedIn && !authBusy;
    if (authOpen) {
      authOpen.textContent = loggedIn ? authState.user.username : '登录';
      authOpen.title = loggedIn ? '当前账号：' + authState.user.username : '登录或注册账号';
      authOpen.setAttribute('aria-label', loggedIn ? '当前账号：' + authState.user.username : '登录或注册账号');
    }
    if (authSummary) {
      authSummary.textContent = loggedIn ? '当前账号：' + authState.user.username
        : mode === 'pending' ? '正在检查账号状态…'
        : mode === 'restricted' ? '未登录（当前入口需 HTTPS）'
        : mode === 'legacy' ? '未登录（当前环境未启用账号功能）' : '未登录';
    }
    if (authHelp) {
      authHelp.textContent = loggedIn ? '个人 API Key 按账号保存在后端，退出后会从页面内存清空。'
        : mode === 'legacy' ? '当前环境未启用账号服务（旧版本或离线预览），无需登录即可继续使用。'
        : mode === 'pending' ? '正在检查账号登录状态…'
        : mode === 'restricted' ? '当前不是 HTTPS 入口，无法登录或注册。请改用 HTTPS 地址访问本站后再登录或注册；本页不会发送密码。'
        : '登录后可保存个人 API Key，并查看属于你的体检报告。没有账号可点击“注册新账号”（密码至少 10 位）。';
    }
    if (usernameInput) usernameInput.disabled = !canUseForm;
    if (passwordInput) passwordInput.disabled = !canUseForm;
    if (loginBtn) loginBtn.disabled = !canUseForm;
    if (registerBtn) registerBtn.disabled = !canUseForm;
    if (logoutBtn) {
      logoutBtn.disabled = !(isAccount && loggedIn && !authBusy);
      logoutBtn.hidden = !loggedIn;
    }
    if (accountForm) accountForm.hidden = loggedIn || mode === 'legacy';
    if (accountSection) accountSection.dataset.authMode = mode;
  }

  function setAuthStatus(message, isError = false) {
    if (!authStatus) return;
    authStatus.textContent = message || '';
    authStatus.classList.toggle('is-error', Boolean(isError));
  }

  function emitAuthChanged() {
    window.dispatchEvent(new CustomEvent('section-auth-changed', {
      detail: { user: authState.user, authAvailable: authState.authAvailable },
    }));
  }

  function hydrateModelState(info) {
    persistent = info?.modelStorage === true;
    if (!personalAllowed()) {
      savedModel = null;
      key.value = '';
      baseInput.value = '';
      select({ source: 'rules' });
      return;
    }
    if (!persistent) {
      savedModel = null;
      if (!['rules', 'personal', 'server'].includes(selection.source)) select({ source: 'rules' });
      renderChoice();
      return;
    }
    savedModel = info?.saved ? info.saved : null;
    if (savedModel && savedModel.active !== false && providerAvailable(info, savedModel.provider) && savedUsable(savedModel) && personalTransport()) {
      select({ source: 'personal', provider: savedModel.provider, model: savedModel.model });
    } else {
      select({ source: 'rules' });
    }
  }

  function renderDialogInfo(info) {
    const providers = Array.isArray(info?.providers) ? info.providers : [];
    const serverOption = source.options.namedItem('model-server');
    const ownOption = source.options.namedItem('model-own');
    if (serverOption) serverOption.disabled = !(info?.local && info?.enabled);
    if (ownOption) ownOption.disabled = !providers.length || !personalTransport() || !personalAllowed();
    provider.replaceChildren(...providers.map(p => new Option(p.name, p.id, false, false)));
    for (const [i, p] of providers.entries()) provider.options[i].dataset.model = p.model;
    if (persistent) {
      const hasSaved = Boolean(savedModel && providerAvailable(info, savedModel.provider) && savedUsable(savedModel) && personalTransport() && personalAllowed());
      if (hasSaved) {
        provider.value = savedModel.provider;
        model.value = savedModel.model;
        baseInput.value = savedModel.provider === 'custom' ? savedModel.baseUrl.trim() : '';
      } else {
        model.value = provider.selectedOptions[0]?.dataset.model || '';
        baseInput.value = '';
      }
      if (hasSaved && savedModel.active !== false) select({ source: 'personal', provider: savedModel.provider, model: savedModel.model });
      else select({ source: 'rules' });
      source.value = selection.source;
      if (!personalAllowed()) sharedNote.textContent = accountRestrictionNote();
      else if (hasSaved) {
        if (savedModel.provider === 'custom') {
          sharedNote.textContent = savedModel.active === false
            ? '自定义接口已由后端加密保存（Key不回显）；当前仅使用规则，选择“个人 API Key”可重新启用。'
            : '自定义接口已由后端加密保存（Key不回显）；刷新后仍会继续使用。';
        } else {
          sharedNote.textContent = savedModel.active === false
            ? '你的模型配置已保存在后端，但当前仅使用规则。选择“个人 API Key”可重新启用。'
            : '你的模型配置已由后端加密保存（Key 不回显）；刷新后仍会继续使用。';
        }
      }
      else sharedNote.textContent = providers.length && personalTransport()
        ? '尚未保存模型配置。填写后点击“保存并使用”，Key 会加密保存在后端。'
        : '当前入口无法保存个人模型配置；仅规则模式可用。';
    } else {
      // Backward-compatible in-memory flow for older backends and offline UI tests.
      source.value = selection.source;
      if (!source.value || source.selectedOptions[0]?.disabled) source.value = 'rules';
      if (selection.source === 'personal' && [...provider.options].some(o => o.value === selection.provider)) provider.value = selection.provider;
      if (provider.value === 'custom') {
        baseInput.value = selection.source === 'personal' && selection.provider === 'custom' && typeof selection.baseUrl === 'string'
          ? selection.baseUrl : '';
      } else {
        baseInput.value = '';
      }
      model.value = usesSavedKey() ? selection.model : provider.selectedOptions[0]?.dataset.model || '';
      if (!personalAllowed()) sharedNote.textContent = accountRestrictionNote();
      else sharedNote.textContent = info?.enabled ? `本机环境模型：${info.model}（${info.endpoint || '未显示地址'}）` : '此部署不提供共享模型额度。';
    }
  }

  function applyStatusInfo(info, { dialogOpen = false } = {}) {
    lastStatusInfo = info;
    hydrateModelState(info);
    if (dialog.open || dialogOpen) {
      renderDialogInfo(info);
      update();
    }
  }

  function resetModelSessionState() {
    savedModel = null;
    persistent = false;
    select({ source: 'rules' });
    key.value = '';
    baseInput.value = '';
    invalidateTest();
    if (dialog.open) {
      source.value = 'rules';
      const ownOption = source.options.namedItem('model-own');
      if (ownOption) ownOption.disabled = true;
      sharedNote.textContent = accountRestrictionNote();
      status.textContent = '';
      apply.disabled = false;
      test.disabled = false;
      update();
    }
  }

  async function refreshModelStatus({ afterAuth = false } = {}) {
    const token = ++statusSeq;
    try {
      const info = await getStatus(AbortSignal.timeout(5000));
      if (token !== statusSeq) return false;
      applyStatusInfo(info, { dialogOpen: false });
      if (dialog.open) {
        if (afterAuth) status.textContent = '';
        apply.disabled = false;
        test.disabled = false;
        update();
      }
      return true;
    } catch {
      if (token !== statusSeq) return false;
      if (dialog.open) {
        if (!personalAllowed()) {
          resetModelSessionState();
        } else if (afterAuth) {
          sharedNote.textContent = '无法读取模型配置服务，请稍后重试。';
        }
      }
      return false;
    }
  }

  function applyAuthSession() {
    renderAccount();
    if (authState.mode === 'legacy') {
      if (lastStatusInfo) {
        hydrateModelState(lastStatusInfo);
        renderChoice();
        if (dialog.open) { renderDialogInfo(lastStatusInfo); update(); }
      }
      return;
    }
    if (!personalAllowed()) {
      savedModel = null;
      key.value = '';
      baseInput.value = '';
      select({ source: 'rules' });
      if (lastStatusInfo) {
        hydrateModelState(lastStatusInfo);
        if (dialog.open) { renderDialogInfo(lastStatusInfo); update(); }
      } else {
        persistent = false;
        renderChoice();
        if (dialog.open) {
          source.value = 'rules';
          const ownOption = source.options.namedItem('model-own');
          if (ownOption) ownOption.disabled = true;
          sharedNote.textContent = accountRestrictionNote();
          update();
        }
      }
      return;
    }
    void refreshModelStatus({ afterAuth: true });
  }

  async function getStatus(signal) {
    const res = await fetch('/api/ai/status', { mode: 'same-origin', redirect: 'error', cache: 'no-store', signal });
    if (!res.ok) throw new Error();
    return res.json();
  }

  function invalidateTest() {
    if (connectionTest) {
      connectionTest.abort();
      connectionTest = null;
      test.disabled = false;
    }
    status.textContent = '';
  }

  function focusAccountArea() {
    if (!dialog.open) return;
    if (accountSection) {
      try { accountSection.scrollIntoView({ block: 'nearest' }); } catch { /* older test shims */ }
    }
    if (usernameInput && !usernameInput.disabled) usernameInput.focus({ preventScroll: true });
    else if (accountSection && typeof accountSection.focus === 'function') accountSection.focus({ preventScroll: true });
  }

  dialog.addEventListener('close', () => {
    if (!dialog.open) {
      revision++;
      key.value = '';
      baseInput.value = '';
      if (passwordInput) passwordInput.value = '';
      invalidateTest();
    }
  });

  async function openDialog({ focusAccount = false } = {}) {
    if (dialog.open) {
      if (focusAccount) focusAccountArea();
      return;
    }
    invalidateTest();
    const opened = ++revision;
    source.value = 'rules';
    source.options.namedItem('model-server').disabled = true;
    source.options.namedItem('model-own').disabled = true;
    key.value = '';
    baseInput.value = '';
    update();
    sharedNote.textContent = '';
    status.textContent = '正在读取可用配置…';
    apply.disabled = test.disabled = true;
    renderAccount();
    dialog.showModal();
    if (focusAccount) requestAnimationFrame(() => { if (dialog.open) focusAccountArea(); });
    const token = ++statusSeq;
    try {
      const info = await getStatus(AbortSignal.timeout(5000));
      if (!dialog.open || opened !== revision || token !== statusSeq) return;
      applyStatusInfo(info, { dialogOpen: true });
      status.textContent = '';
      apply.disabled = test.disabled = false;
      update();
    } catch {
      if (!dialog.open || opened !== revision || token !== statusSeq) return;
      status.textContent = persistent ? '无法读取模型配置服务，请稍后重试。' : '无法读取模型能力；仍可清除配置并切回规则。';
      apply.disabled = false;
      update();
    }
  }

  open.addEventListener('click', () => { void openDialog(); });
  authOpen?.addEventListener('click', () => { void openDialog({ focusAccount: true }); });

  const configured = () => {
    const cfg = draft();
    if (!source.selectedOptions[0] || source.selectedOptions[0].disabled) return null;
    if (cfg.source === 'personal') {
      if (!cfg.apiKey && usesSavedKey()) cfg.apiKey = selection.apiKey;
      if (cfg.provider === 'custom') {
        if (!cfg.provider || !cfg.model || !cfg.baseUrl || !cfg.apiKey) { status.textContent = '请选择自定义供应商并填写接口地址、模型名和 API Key。'; return null; }
      } else if (!cfg.provider || !cfg.apiKey || !cfg.model) { status.textContent = '请选择供应商并填写该供应商的模型和 API Key。'; return null; }
    }
    return cfg;
  };
  const draft = () => {
    if (source.value !== 'personal') return { source: source.value };
    const cfg = { source: 'personal', provider: provider.value, model: model.value.trim(), apiKey: key.value.trim() };
    if (provider.value === 'custom') cfg.baseUrl = baseInput.value.trim();
    return cfg;
  };

  const clearDraftKey = () => { key.value = ''; invalidateTest(); update(); };
  source.addEventListener('change', clearDraftKey);
  provider.addEventListener('change', () => {
    baseInput.value = '';
    model.value = provider.value === 'custom' ? '' : provider.selectedOptions[0]?.dataset.model || '';
    clearDraftKey();
  });
  model.addEventListener('input', () => { invalidateTest(); update(); });
  key.addEventListener('input', invalidateTest);
  baseInput.addEventListener('input', () => { invalidateTest(); update(); });

  async function submitAuth(path, action) {
    if (authBusy) return;
    if (authState.mode !== 'account' || !authState.authAvailable) {
      setAuthStatus(authState.mode === 'restricted'
        ? '当前不是 HTTPS 入口，无法登录或注册；请通过 HTTPS 地址访问。'
        : '当前环境未启用账号服务。', true);
      return;
    }
    const username = usernameInput.value.trim();
    const password = passwordInput.value;
    if (!username) { setAuthStatus('请输入用户名。', true); usernameInput.focus(); return; }
    if (!password) { setAuthStatus('请输入密码。', true); passwordInput.focus(); return; }
    authBusy = true;
    setAuthStatus(action === 'register' ? '正在注册…' : '正在登录…');
    renderAccount();
    try {
      const res = await fetch(path, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        mode: 'same-origin', redirect: 'error', cache: 'no-store', credentials: 'same-origin',
        body: JSON.stringify({ username, password }),
      });
      const data = await res.json().catch(() => ({}));
      const user = cleanUser(data?.user);
      if (!res.ok || data?.ok !== true || !user) {
        const code = typeof data?.code === 'string' ? data.code
          : Object.hasOwn(AUTH_ERRORS, data?.error) ? data.error
          : Object.hasOwn(AUTH_ERRORS, data?.message) ? data.message : '';
        const message = typeof data?.message === 'string' ? data.message : typeof data?.error === 'string' ? data.error : '';
        throw Object.assign(new Error(message), { code });
      }
      passwordInput.value = '';
      key.value = '';
      baseInput.value = '';
      savedModel = null;
      lastStatusInfo = null;
      authState = { mode: 'account', authAvailable: true, authenticated: true, user };
      setAuthStatus(action === 'login' ? '登录成功。' : '注册成功，已自动登录。');
      renderAccount();
      emitAuthChanged();
      void refreshModelStatus({ afterAuth: true });
    } catch (err) {
      if (err?.name === 'TimeoutError' || err?.name === 'AbortError') setAuthStatus('请求超时，请检查网络后重试。', true);
      else setAuthStatus(authErrorMessage(err), true);
    } finally {
      authBusy = false;
      renderAccount();
    }
  }

  async function logout() {
    if (authBusy) return;
    if (authState.mode !== 'account' || !authState.authenticated) return;
    authBusy = true;
    setAuthStatus('正在退出登录…');
    renderAccount();
    try {
      const res = await fetch('/api/auth/logout', {
        method: 'POST', mode: 'same-origin', redirect: 'error', cache: 'no-store', credentials: 'same-origin',
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok || data?.ok === false) {
        const code = typeof data?.code === 'string' ? data.code : '';
        throw Object.assign(new Error(typeof data?.error === 'string' ? data.error : ''), { code });
      }
      passwordInput.value = '';
      usernameInput.value = '';
      lastStatusInfo = null;
      authState = { mode: 'account', authAvailable: true, authenticated: false, user: null };
      resetModelSessionState();
      setAuthStatus('已退出登录。');
      renderAccount();
      emitAuthChanged();
      void refreshModelStatus({ afterAuth: true });
    } catch (err) {
      setAuthStatus(authErrorMessage(err), true);
    } finally {
      authBusy = false;
      renderAccount();
    }
  }

  loginBtn?.addEventListener('click', () => { void submitAuth('/api/auth/login', 'login'); });
  registerBtn?.addEventListener('click', () => { void submitAuth('/api/auth/register', 'register'); });
  logoutBtn?.addEventListener('click', () => { void logout(); });
  for (const input of [usernameInput, passwordInput]) {
    input?.addEventListener('keydown', event => {
      if (event.key === 'Enter') {
        event.preventDefault();
        if (loginBtn && !loginBtn.disabled) loginBtn.click();
      }
    });
  }

  form.addEventListener('submit', async event => {
    event.preventDefault();
    if (apply.disabled) return;
    if (authState.mode !== 'legacy' && !personalAllowed()) {
      if (source.value === 'rules') {
        select({ source: 'rules' });
        clearDraftKey();
        dialog.close();
        return;
      }
      status.textContent = accountRestrictionNote();
      return;
    }
    if (!persistent) {
      const cfg = configured();
      if (!cfg) return;
      select(cfg);
      clearDraftKey();
      dialog.close();
      return;
    }
    if (source.value === 'rules') {
      apply.disabled = true;
      try {
        if (savedModel?.active !== false) {
          const res = await fetch('/api/model/config', { method: 'POST', headers: { 'content-type': 'application/json' },
            mode: 'same-origin', redirect: 'error', cache: 'no-store', body: JSON.stringify({ active: false }) });
          const data = await res.json().catch(() => ({}));
          if (!res.ok) throw new Error(data.code || 'SAVE_FAILED');
          if (data.saved) savedModel = data.saved;
        }
        select({ source: 'rules' });
        clearDraftKey();
        dialog.close();
      } catch (err) {
        status.textContent = err?.message === 'AUTH_REQUIRED' || err?.message === 'MODEL_CONFIG_REQUIRED'
          ? '请先登录账号后再操作模型配置。' : '暂时无法保存当前模型选择，请稍后重试。';
      } finally { apply.disabled = false; }
      return;
    }
    if (source.value !== 'personal') { status.textContent = '请选择保存个人模型配置。'; return; }
    const providerId = provider.value, modelName = model.value.trim(), suppliedKey = key.value.trim();
    const custom = providerId === 'custom';
    const baseUrl = custom ? baseInput.value.trim() : '';
    if (!providerId || !modelName) { status.textContent = custom ? '请选择自定义供应商并填写模型名。' : '请选择供应商并填写模型名。'; return; }
    if (custom && !baseUrl) { status.textContent = '请填写自定义接口地址（https://host/v1 或完整 /chat/completions 地址）。'; return; }
    const canReuseKey = custom
      ? Boolean(savedModel && savedModel.provider === 'custom' && savedModel.model === modelName
          && typeof savedModel.baseUrl === 'string' && savedModel.baseUrl
          && normalizeBaseUrl(savedModel.baseUrl) === normalizeBaseUrl(baseUrl))
      : Boolean(sameSavedProvider() && savedModel?.active !== undefined);
    if (!suppliedKey && !canReuseKey) {
      status.textContent = custom
        ? '请填写该接口的 API Key；更换接口地址或模型后需重新填写。'
        : '请填写该供应商的 API Key 并保存。';
      return;
    }
    apply.disabled = true;
    try {
      const payload = { provider: providerId, model: modelName, active: true };
      if (custom) payload.baseUrl = baseUrl;
      if (suppliedKey) payload.apiKey = suppliedKey;
      const res = await fetch('/api/model/config', { method: 'POST', headers: { 'content-type': 'application/json' },
        mode: 'same-origin', redirect: 'error', cache: 'no-store', body: JSON.stringify(payload) });
      const data = await res.json().catch(() => ({}));
      if (!res.ok || !data.saved) throw new Error(data.code || 'SAVE_FAILED');
      savedModel = data.saved;
      select({ source: 'personal', provider: savedModel.provider, model: savedModel.model });
      key.value = '';
      invalidateTest();
      dialog.close();
    } catch (err) {
      const code = err?.message;
      status.textContent = code === 'MODEL_STORAGE_UNAVAILABLE' ? '模型配置存储暂不可用，请稍后重试。' :
        code === 'AUTH_REQUIRED' || code === 'MODEL_CONFIG_REQUIRED' ? '请先登录账号后再保存模型配置。' :
        code === 'HTTPS_REQUIRED' ? '模型配置只能通过 HTTPS 站点保存。' :
        code === 'INVALID_ENDPOINT' ? '接口地址无效：仅支持 HTTPS 公网地址，http 回环地址仅限本机开发。' :
        code === 'API_KEY_REQUIRED' ? (custom
          ? '接口地址或模型与已保存配置不一致，请重新填写 API Key 后保存。'
          : '请检查供应商、模型名和 API Key。') :
        code === 'INVALID_MODEL_CONFIG' || code === 'UNSUPPORTED_PROVIDER' ? '请检查供应商、模型名和 API Key。' : '保存失败，请稍后重试。';
    } finally { apply.disabled = false; }
  });

  reset.addEventListener('click', async () => {
    if (authState.mode !== 'legacy' && !personalAllowed()) {
      select({ source: 'rules' });
      source.value = 'rules';
      baseInput.value = '';
      clearDraftKey();
      status.textContent = '';
      dialog.close();
      return;
    }
    if (!persistent) { select({ source: 'rules' }); source.value = 'rules'; baseInput.value = ''; clearDraftKey(); dialog.close(); return; }
    reset.disabled = true;
    try {
      const res = await fetch('/api/model/config', { method: 'DELETE', mode: 'same-origin', redirect: 'error', cache: 'no-store' });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.code || 'RESET_FAILED');
      savedModel = null;
      baseInput.value = '';
      clearDraftKey();
      select({ source: 'rules' }); source.value = 'rules';
      update();
      dialog.close();
    } catch (err) {
      status.textContent = err?.message === 'AUTH_REQUIRED' ? '请先登录账号后再清除模型配置。' : '清除失败，请稍后重试。';
    } finally { reset.disabled = false; }
  });
  dialog.querySelector('#model-close').addEventListener('click', () => dialog.close());

  test.addEventListener('click', async () => {
    if (source.value === 'rules') { status.textContent = '仅规则模式不调用模型。'; return; }
    let cfg;
    const customTest = provider.value === 'custom';
    if (!persistent) { cfg = configured(); if (!cfg) return; }
    else {
      if (source.value !== 'personal') return;
      const entered = key.value.trim();
      const modelName = model.value.trim();
      const providerId = provider.value;
      const baseUrl = providerId === 'custom' ? baseInput.value.trim() : '';
      if (!providerId || !modelName) { status.textContent = '请先填写供应商和模型名。'; return; }
      if (providerId === 'custom' && !baseUrl) { status.textContent = '请先填写自定义接口地址。'; return; }
      if (providerId === 'custom' && baseUrl) {
        const isLoopback = (host) => /^(localhost|127(?:\.\d{1,3}){3}|\[?::1\]?)$/i.test(String(host || '').replace(/^\[|\]$/g, ''));
        try {
          if (isLoopback(new URL(baseUrl).hostname) && !isLoopback(location.hostname)) {
            status.textContent = '这个接口指向本机回环地址（127.0.0.1 或 localhost）。当前页面由线上站点打开，线上后端无法访问你电脑上的本地模型网关；请填写可公网访问的 HTTPS 接口，或在本机运行本站后再测试本机网关。';
            return;
          }
        } catch { /* URL 格式错误会由后端返回明确提示 */ }
      }
      if (entered) {
        cfg = { source: 'personal', provider: providerId, model: modelName, apiKey: entered };
        if (providerId === 'custom') cfg.baseUrl = baseUrl;
      } else if (providerId === 'custom') {
        const savedCustomMatch = Boolean(savedModel && savedModel.provider === 'custom' && savedModel.model === modelName
          && typeof savedModel.baseUrl === 'string' && savedModel.baseUrl
          && normalizeBaseUrl(savedModel.baseUrl) === normalizeBaseUrl(baseUrl));
        if (savedCustomMatch) cfg = { source: 'personal', provider: 'custom', model: modelName };
        else {
          status.textContent = savedModel?.provider === 'custom'
            ? '接口地址或模型已变更，请重新填写 API Key 后再测试。'
            : '测试新接口前请填写 API Key 并保存，或先点击“保存并使用”。';
          return;
        }
      } else if (savedModel && savedModel.provider === providerId && savedModel.model === modelName) {
        cfg = { source: 'personal', provider: providerId, model: modelName };
      } else { status.textContent = '测试新模型前请填写 API Key 并保存，或先点击“保存并使用”。'; return; }
    }
    const active = connectionTest = new AbortController();
    const timeout = setTimeout(() => active.abort(), 15000);
    test.disabled = true;
    status.textContent = '正在测试（可能产生少量用量）…';
    try {
      const res = await postModel('/api/ai/status', {}, cfg, active.signal);
      const result = await res.json().catch(() => ({}));
      if (dialog.open && connectionTest === active) {
        const code = typeof result?.code === 'string' ? result.code : '';
        status.textContent = res.ok && result.ok ? `连接成功 · ${result.elapsedMs} ms`
          : res.status === 401 || code === 'AUTH_REQUIRED' ? '请先登录账号后再测试模型。'
          : code === 'INVALID_ENDPOINT' ? '接口地址无效：仅支持 HTTPS 公网地址，http 回环地址仅限本机开发。'
          : code === 'API_KEY_REQUIRED' ? '接口地址或模型已变更，请重新填写 API Key 后再测试。'
          : code === 'MODEL_CONFIG_REQUIRED' ? '请先保存并启用个人模型配置后再测试。'
          : customTest ? '连接未成功，请检查接口地址、模型名称和 Key。'
          : '连接未成功，请检查供应商、模型名称和 Key。';
      }
    } catch { if (dialog.open && connectionTest === active) status.textContent = '连接测试未完成。'; }
    finally {
      clearTimeout(timeout);
      if (connectionTest === active) { connectionTest = null; test.disabled = false; }
    }
  });

  ui = {
    renderAccount,
    applyAuthSession,
    openAccountDialog: () => openDialog({ focusAccount: true }),
  };
  renderAccount();

  // Restore an active saved personal model after a reload. Legacy backends simply omit modelStorage.
  const startupToken = ++statusSeq;
  getStatus(AbortSignal.timeout(5000)).then(info => {
    if (startupToken !== statusSeq) return;
    lastStatusInfo = info;
    if (authState.mode === 'pending') return;
    hydrateModelState(info);
    if (dialog.open) { renderDialogInfo(info); update(); }
  }).catch(() => {});
}
