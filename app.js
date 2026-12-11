(() => {
  'use strict';

  const USER_NAME = 'Adriana Arrais';
  const BACKUP_URL = 'https://script.google.com/macros/s/AKfycbwE4Mkyz5Tj0hLGBU3CPzlUzqYv4abxZn_HmzOKSS722EEvhP_Y2wzWLuhuGIt1q5mApg/exec';

  const STORAGE_KEYS = {
    VERIFIER: 'arrais_auth_verifier',
    VAULT_SALT: 'arrais_vault_salt',
    VAULT_DATA: 'arrais_vault_enc',
    WEBAUTHN_CRED_ID: 'arrais_webauthn_cred_id'
  };

  const IDB_NAME = 'ArraisSeguroDB';
  const IDB_STORE = 'keys';
  const IDB_KEY_NAME = 'vaultKey';
  const PBKDF2_ITERATIONS = 100000;
  const CLIPBOARD_CLEAR_MS = 45000;

  // Estado em memória (limpo ao bloquear)
  let sessionMasterPassword = null;
  let sessionVaultKey = null;
  let vaultEntries = [];
  let visiblePasswords = new Set();
  let clipboardTimerId = null;
  let toastTimerId = null;
  let isAuthenticatingBiometric = false;

  // Elementos DOM
  const els = {
    setupView: document.getElementById('setupView'),
    lockView: document.getElementById('lockView'),
    vaultView: document.getElementById('vaultView'),

    setupForm: document.getElementById('setupForm'),
    setupPassword: document.getElementById('setupPassword'),
    setupConfirmPassword: document.getElementById('setupConfirmPassword'),
    setupError: document.getElementById('setupError'),
    setupBiometricBox: document.getElementById('setupBiometricBox'),
    setupBiometricBtn: document.getElementById('setupBiometricBtn'),

    biometricUnlockSection: document.getElementById('biometricUnlockSection'),
    biometricUnlockBtn: document.getElementById('biometricUnlockBtn'),
    unlockForm: document.getElementById('unlockForm'),
    unlockPassword: document.getElementById('unlockPassword'),
    unlockError: document.getElementById('unlockError'),

    searchInput: document.getElementById('searchInput'),
    clearSearchBtn: document.getElementById('clearSearchBtn'),
    vaultCount: document.getElementById('vaultCount'),
    vaultList: document.getElementById('vaultList'),
    emptyState: document.getElementById('emptyState'),
    emptyStateText: document.getElementById('emptyStateText'),
    addEntryBtn: document.getElementById('addEntryBtn'),
    openBackupBtn: document.getElementById('openBackupBtn'),
    openSettingsBtn: document.getElementById('openSettingsBtn'),

    entryModal: document.getElementById('entryModal'),
    entryModalTitle: document.getElementById('entryModalTitle'),
    entryForm: document.getElementById('entryForm'),
    entryId: document.getElementById('entryId'),
    entryTitulo: document.getElementById('entryTitulo'),
    entryUsuario: document.getElementById('entryUsuario'),
    entrySenha: document.getElementById('entrySenha'),
    entrySite: document.getElementById('entrySite'),
    entryNotas: document.getElementById('entryNotas'),
    entryFormError: document.getElementById('entryFormError'),
    generatePassBtn: document.getElementById('generatePassBtn'),

    backupModal: document.getElementById('backupModal'),
    backupLoading: document.getElementById('backupLoading'),
    backupLoadingText: document.getElementById('backupLoadingText'),
    backupStatusMsg: document.getElementById('backupStatusMsg'),
    uploadBackupBtn: document.getElementById('uploadBackupBtn'),
    downloadBackupBtn: document.getElementById('downloadBackupBtn'),

    settingsModal: document.getElementById('settingsModal'),
    biometricSettingStatus: document.getElementById('biometricSettingStatus'),
    toggleBiometricBtn: document.getElementById('toggleBiometricBtn'),
    lockNowBtn: document.getElementById('lockNowBtn'),
    resetVaultBtn: document.getElementById('resetVaultBtn'),

    confirmModal: document.getElementById('confirmModal'),
    confirmTitle: document.getElementById('confirmTitle'),
    confirmMessage: document.getElementById('confirmMessage'),
    confirmCancelBtn: document.getElementById('confirmCancelBtn'),
    confirmOkBtn: document.getElementById('confirmOkBtn'),

    masterPromptModal: document.getElementById('masterPromptModal'),
    masterPromptForm: document.getElementById('masterPromptForm'),
    masterPromptInput: document.getElementById('masterPromptInput'),
    masterPromptError: document.getElementById('masterPromptError'),
    masterPromptCancelBtn: document.getElementById('masterPromptCancelBtn'),

    toast: document.getElementById('toast')
  };

  // ========================
  // UTILITÁRIOS DE CONVERSÃO
  // ========================
  const encoder = new TextEncoder();
  const decoder = new TextDecoder();

  function toBase64(bytes) {
    let binary = '';
    const chunkSize = 0x8000;
    for (let i = 0; i < bytes.length; i += chunkSize) {
      binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
    }
    return btoa(binary);
  }

  function fromBase64(base64) {
    const binary = atob(base64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
  }

  function concatBytes(...arrays) {
    const total = arrays.reduce((sum, arr) => sum + arr.length, 0);
    const result = new Uint8Array(total);
    let offset = 0;
    for (const arr of arrays) {
      result.set(arr, offset);
      offset += arr.length;
    }
    return result;
  }

  function escapeHtml(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function showToast(message, duration = 3500) {
    els.toast.textContent = message;
    els.toast.classList.remove('hidden');
    clearTimeout(toastTimerId);
    toastTimerId = setTimeout(() => {
      els.toast.classList.add('hidden');
    }, duration);
  }

  function setError(el, message) {
    if (!message) {
      el.textContent = '';
      el.classList.add('hidden');
      return;
    }
    el.textContent = message;
    el.classList.remove('hidden');
  }

  // ========================
  // WEB CRYPTO API (SHA-256 + PBKDF2 + AES-256-GCM)
  // ========================
  async function computeVerifierHash(password, saltBytes) {
    const pwdBytes = encoder.encode(password);
    const combined = concatBytes(saltBytes, pwdBytes);
    const digest = await crypto.subtle.digest('SHA-256', combined);
    return toBase64(new Uint8Array(digest));
  }

  async function verifyMasterPassword(password) {
    const raw = localStorage.getItem(STORAGE_KEYS.VERIFIER);
    if (!raw) return false;
    try {
      const { salt, hash } = JSON.parse(raw);
      const saltBytes = fromBase64(salt);
      const candidateHash = await computeVerifierHash(password, saltBytes);
      return candidateHash === hash;
    } catch {
      return false;
    }
  }

  async function deriveAesKey(password, saltBytes, extractable = false) {
    const keyMaterial = await crypto.subtle.importKey(
      'raw',
      encoder.encode(password),
      'PBKDF2',
      false,
      ['deriveKey']
    );
    return crypto.subtle.deriveKey(
      {
        name: 'PBKDF2',
        salt: saltBytes,
        iterations: PBKDF2_ITERATIONS,
        hash: 'SHA-256'
      },
      keyMaterial,
      { name: 'AES-GCM', length: 256 },
      extractable,
      ['encrypt', 'decrypt']
    );
  }

  async function encryptWithKey(plaintext, aesKey) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const cipherBuffer = await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv },
      aesKey,
      encoder.encode(plaintext)
    );
    return toBase64(concatBytes(iv, new Uint8Array(cipherBuffer)));
  }

  async function decryptWithKey(base64Payload, aesKey) {
    const data = fromBase64(base64Payload);
    if (data.length < 13) throw new Error('Dados inválidos.');
    const iv = data.subarray(0, 12);
    const ciphertext = data.subarray(12);
    const plainBuffer = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv },
      aesKey,
      ciphertext
    );
    return decoder.decode(plainBuffer);
  }

  // Criptografia individual de campos para nuvem: Base64(Salt[16] + IV[12] + Ciphertext)
  async function encryptFieldForCloud(plaintext, password) {
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const key = await deriveAesKey(password, salt, false);
    const cipherBuffer = await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv },
      key,
      encoder.encode(String(plaintext ?? ''))
    );
    return toBase64(concatBytes(salt, iv, new Uint8Array(cipherBuffer)));
  }

  async function decryptFieldFromCloud(base64Payload, password) {
    if (base64Payload === null || base64Payload === undefined || base64Payload === '') {
      return '';
    }
    const data = fromBase64(String(base64Payload));
    if (data.length < 29) {
      throw new Error('Payload criptografado inválido.');
    }
    const salt = data.subarray(0, 16);
    const iv = data.subarray(16, 28);
    const ciphertext = data.subarray(28);
    const key = await deriveAesKey(password, salt, false);
    const plainBuffer = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv },
      key,
      ciphertext
    );
    return decoder.decode(plainBuffer);
  }

  // ========================
  // INDEXEDDB PARA CHAVE BIOMÉTRICA NÃO-EXTRAÍVEL
  // ========================
  function openKeysDb() {
    return new Promise((resolve, reject) => {
      const req = indexedDB.open(IDB_NAME, 1);
      req.onupgradeneeded = () => {
        const db = req.result;
        if (!db.objectStoreNames.contains(IDB_STORE)) {
          db.createObjectStore(IDB_STORE);
        }
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
    });
  }

  async function saveBiometricVaultKey(cryptoKey) {
    const db = await openKeysDb();
    return new Promise((resolve, reject) => {
      const tx = db.transaction(IDB_STORE, 'readwrite');
      tx.objectStore(IDB_STORE).put(cryptoKey, IDB_KEY_NAME);
      tx.oncomplete = () => {
        db.close();
        resolve();
      };
      tx.onerror = () => {
        db.close();
        reject(tx.error);
      };
    });
  }

  async function loadBiometricVaultKey() {
    const db = await openKeysDb();
    return new Promise((resolve, reject) => {
      const tx = db.transaction(IDB_STORE, 'readonly');
      const req = tx.objectStore(IDB_STORE).get(IDB_KEY_NAME);
      req.onsuccess = () => {
        db.close();
        resolve(req.result || null);
      };
      req.onerror = () => {
        db.close();
        reject(req.error);
      };
    });
  }

  async function clearBiometricStorage() {
    localStorage.removeItem(STORAGE_KEYS.WEBAUTHN_CRED_ID);
    try {
      const db = await openKeysDb();
      await new Promise((resolve) => {
        const tx = db.transaction(IDB_STORE, 'readwrite');
        tx.objectStore(IDB_STORE).delete(IDB_KEY_NAME);
        tx.oncomplete = () => {
          db.close();
          resolve();
        };
        tx.onerror = () => {
          db.close();
          resolve();
        };
      });
    } catch {
      // Ignora erro de limpeza do IndexedDB
    }
  }

  // ========================
  // WEBAUTHN (FACE ID / TOUCH ID)
  // ========================
  async function isPlatformAuthenticatorAvailable() {
    if (!window.PublicKeyCredential || !navigator.credentials) return false;
    try {
      return await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable();
    } catch {
      return false;
    }
  }

  function isBiometricEnabled() {
    return Boolean(localStorage.getItem(STORAGE_KEYS.WEBAUTHN_CRED_ID));
  }

  async function registerBiometric(vaultKey) {
    const available = await isPlatformAuthenticatorAvailable();
    if (!available) {
      throw new Error('Face ID / Touch ID não está disponível neste navegador ou contexto.');
    }

    const challenge = crypto.getRandomValues(new Uint8Array(32));
    const userId = encoder.encode('adriana-arrais-vault');

    isAuthenticatingBiometric = true;
    try {
      const credential = await navigator.credentials.create({
        publicKey: {
          challenge,
          rp: { name: 'ArraisSeguro' },
          user: {
            id: userId,
            name: 'adriana@arraisseguro.local',
            displayName: USER_NAME
          },
          pubKeyCredParams: [
            { type: 'public-key', alg: -7 },
            { type: 'public-key', alg: -257 }
          ],
          authenticatorSelection: {
            authenticatorAttachment: 'platform',
            userVerification: 'required',
            residentKey: 'preferred'
          },
          timeout: 60000
        }
      });

      if (!credential) {
        throw new Error('Cadastro biométrico cancelado.');
      }

      const credIdBase64 = toBase64(new Uint8Array(credential.rawId));
      await saveBiometricVaultKey(vaultKey);
      localStorage.setItem(STORAGE_KEYS.WEBAUTHN_CRED_ID, credIdBase64);
    } finally {
      isAuthenticatingBiometric = false;
    }
  }

  async function authenticateBiometric() {
    const credIdBase64 = localStorage.getItem(STORAGE_KEYS.WEBAUTHN_CRED_ID);
    if (!credIdBase64) throw new Error('Biometria não configurada.');

    const challenge = crypto.getRandomValues(new Uint8Array(32));
    isAuthenticatingBiometric = true;
    try {
      const assertion = await navigator.credentials.get({
        publicKey: {
          challenge,
          allowCredentials: [
            {
              type: 'public-key',
              id: fromBase64(credIdBase64)
            }
          ],
          userVerification: 'required',
          timeout: 60000
        }
      });

      if (!assertion) throw new Error('Autenticação biométrica não concluída.');
      const storedKey = await loadBiometricVaultKey();
      if (!storedKey) {
        throw new Error('Chave biométrica ausente. Entre com sua Senha Mestra.');
      }
      return storedKey;
    } finally {
      isAuthenticatingBiometric = false;
    }
  }

  // ========================
  // PERSISTÊNCIA DO COFRE LOCAL
  // ========================
  function normalizeEntry(raw, fallbackId = Date.now()) {
    return {
      ID: Number(raw.ID) || fallbackId,
      Titulo: String(raw.Titulo ?? '').trim(),
      Usuario: String(raw.Usuario ?? ''),
      Senha: String(raw.Senha ?? ''),
      Site: String(raw.Site ?? '').trim(),
      Notas: String(raw.Notas ?? '')
    };
  }

  async function saveLocalVault() {
    if (!sessionVaultKey) throw new Error('Cofre bloqueado.');
    const json = JSON.stringify(vaultEntries);
    const encrypted = await encryptWithKey(json, sessionVaultKey);
    localStorage.setItem(STORAGE_KEYS.VAULT_DATA, encrypted);
  }

  async function loadLocalVault(vaultKey) {
    const encrypted = localStorage.getItem(STORAGE_KEYS.VAULT_DATA);
    if (!encrypted) {
      vaultEntries = [];
      return;
    }
    const json = await decryptWithKey(encrypted, vaultKey);
    const parsed = JSON.parse(json);
    vaultEntries = Array.isArray(parsed)
      ? parsed.map((item, idx) => normalizeEntry(item, Date.now() + idx))
      : [];
  }

  // ========================
  // FLUXO DE TELAS E BLOQUEIO
  // ========================
  function isConfigured() {
    return Boolean(localStorage.getItem(STORAGE_KEYS.VERIFIER));
  }

  function isUnlocked() {
    return Boolean(sessionVaultKey);
  }

  function showView(viewName) {
    els.setupView.classList.add('hidden');
    els.lockView.classList.add('hidden');
    els.vaultView.classList.add('hidden');

    if (viewName === 'setup') els.setupView.classList.remove('hidden');
    if (viewName === 'lock') els.lockView.classList.remove('hidden');
    if (viewName === 'vault') els.vaultView.classList.remove('hidden');
  }

  function closeAllModals() {
    [
      els.entryModal,
      els.backupModal,
      els.settingsModal,
      els.confirmModal,
      els.masterPromptModal
    ].forEach((dialog) => {
      if (dialog.open) dialog.close();
    });
  }

  function lockVault() {
    sessionMasterPassword = null;
    sessionVaultKey = null;
    vaultEntries = [];
    visiblePasswords.clear();
    els.vaultList.innerHTML = '';
    els.unlockPassword.value = '';
    setError(els.unlockError, '');
    closeAllModals();

    if (!isConfigured()) {
      showView('setup');
      return;
    }

    if (isBiometricEnabled()) {
      els.biometricUnlockSection.classList.remove('hidden');
    } else {
      els.biometricUnlockSection.classList.add('hidden');
    }
    showView('lock');
  }

  async function unlockSuccess(vaultKey, masterPassword = null) {
    await loadLocalVault(vaultKey);
    sessionVaultKey = vaultKey;
    sessionMasterPassword = masterPassword;
    visiblePasswords.clear();
    els.unlockPassword.value = '';
    setError(els.unlockError, '');
    renderVault();
    showView('vault');
  }

  // Bloqueio automático ao ir para segundo plano / abrir app
  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'hidden' && !isAuthenticatingBiometric && isUnlocked()) {
      lockVault();
    }
  });

  // ========================
  // SETUP INICIAL (PRIMEIRO ACESSO)
  // ========================
  let pendingSetupBiometric = false;

  async function initSetupScreen() {
    const bioAvailable = await isPlatformAuthenticatorAvailable();
    if (bioAvailable) {
      els.setupBiometricBox.classList.remove('hidden');
    } else {
      els.setupBiometricBox.classList.add('hidden');
    }
    showView('setup');
  }

  async function completeInitialSetup(enableBiometric) {
    setError(els.setupError, '');
    const pwd = els.setupPassword.value;
    const confirm = els.setupConfirmPassword.value;

    if (pwd.length < 6) {
      setError(els.setupError, 'A Senha Mestra deve ter pelo menos 6 caracteres.');
      return;
    }
    if (pwd !== confirm) {
      setError(els.setupError, 'As senhas digitadas não conferem.');
      return;
    }

    try {
      const authSalt = crypto.getRandomValues(new Uint8Array(16));
      const verifierHash = await computeVerifierHash(pwd, authSalt);
      localStorage.setItem(
        STORAGE_KEYS.VERIFIER,
        JSON.stringify({ salt: toBase64(authSalt), hash: verifierHash })
      );

      const vaultSalt = crypto.getRandomValues(new Uint8Array(16));
      localStorage.setItem(STORAGE_KEYS.VAULT_SALT, toBase64(vaultSalt));

      const vaultKey = await deriveAesKey(pwd, vaultSalt, false);
      sessionVaultKey = vaultKey;
      sessionMasterPassword = pwd;
      vaultEntries = [];
      await saveLocalVault();

      if (enableBiometric) {
        try {
          await registerBiometric(vaultKey);
          showToast('Face ID / Touch ID ativado com sucesso!');
        } catch (bioErr) {
          showToast('Cofre criado! Biometria não ativada: ' + bioErr.message, 4500);
        }
      }

      els.setupPassword.value = '';
      els.setupConfirmPassword.value = '';
      renderVault();
      showView('vault');
    } catch (err) {
      setError(els.setupError, 'Erro ao configurar cofre: ' + err.message);
    }
  }

  els.setupForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    await completeInitialSetup(pendingSetupBiometric);
    pendingSetupBiometric = false;
  });

  els.setupBiometricBtn.addEventListener('click', async () => {
    pendingSetupBiometric = true;
    await completeInitialSetup(true);
    pendingSetupBiometric = false;
  });

  // ========================
  // DESBLOQUEIO
  // ========================
  els.unlockForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    setError(els.unlockError, '');
    const pwd = els.unlockPassword.value;
    if (!pwd) {
      setError(els.unlockError, 'Informe sua Senha Mestra.');
      return;
    }

    const valid = await verifyMasterPassword(pwd);
    if (!valid) {
      setError(els.unlockError, 'Senha Mestra incorreta.');
      return;
    }

    try {
      const vaultSaltB64 = localStorage.getItem(STORAGE_KEYS.VAULT_SALT);
      const vaultSalt = fromBase64(vaultSaltB64);
      const vaultKey = await deriveAesKey(pwd, vaultSalt, false);
      await unlockSuccess(vaultKey, pwd);
    } catch {
      setError(els.unlockError, 'Não foi possível abrir o cofre local.');
    }
  });

  els.biometricUnlockBtn.addEventListener('click', async () => {
    setError(els.unlockError, '');
    try {
      const vaultKey = await authenticateBiometric();
      await unlockSuccess(vaultKey, null);
    } catch (err) {
      setError(els.unlockError, err.message || 'Falha no Face ID / Touch ID.');
    }
  });

  // ========================
  // RENDERIZAÇÃO DO COFRE E BUSCA
  // ========================
  function formatSiteHref(site) {
    if (!site) return '';
    if (/^https?:\/\//i.test(site)) return site;
    return 'https://' + site;
  }

  function renderVault() {
    const query = els.searchInput.value.trim().toLowerCase();
    els.clearSearchBtn.classList.toggle('hidden', query.length === 0);

    const filtered = vaultEntries.filter((entry) => {
      if (!query) return true;
      return (
        entry.Titulo.toLowerCase().includes(query) ||
        entry.Usuario.toLowerCase().includes(query) ||
        entry.Site.toLowerCase().includes(query)
      );
    });

    const total = vaultEntries.length;
    els.vaultCount.textContent =
      total === 1 ? '1 senha salva' : `${total} senhas salvas`;

    if (filtered.length === 0) {
      els.vaultList.innerHTML = '';
      els.emptyState.classList.remove('hidden');
      els.emptyStateText.innerHTML = query
        ? 'Nenhum registro corresponde à sua busca.'
        : 'Toque em <strong>+ Nova Senha</strong> para cadastrar seu primeiro acesso ou restaure um backup da nuvem.';
      return;
    }

    els.emptyState.classList.add('hidden');
    els.vaultList.innerHTML = filtered
      .map((entry) => {
        const isShown = visiblePasswords.has(entry.ID);
        const maskedPass = '••••••••••••';
        const displayPass = isShown ? escapeHtml(entry.Senha || '—') : maskedPass;
        const hasSite = Boolean(entry.Site);
        const siteHref = hasSite ? escapeHtml(formatSiteHref(entry.Site)) : '';

        return `
          <article class="vault-card" data-id="${entry.ID}">
            <div class="card-header">
              <div class="card-title-group">
                <h2 class="card-title">${escapeHtml(entry.Titulo)}</h2>
                ${hasSite ? `<p class="card-site">${escapeHtml(entry.Site)}</p>` : ''}
              </div>
            </div>

            <div class="card-fields">
              <div class="field-row">
                <span class="field-label">Usuário</span>
                <span class="field-value">${escapeHtml(entry.Usuario || '—')}</span>
              </div>
              <div class="field-row">
                <span class="field-label">Senha</span>
                <span class="field-value mono">${displayPass}</span>
              </div>
              ${
                entry.Notas
                  ? `<div class="field-row">
                      <span class="field-label">Notas</span>
                      <div class="field-notes">${escapeHtml(entry.Notas)}</div>
                    </div>`
                  : ''
              }
            </div>

            <div class="card-actions">
              <button type="button" class="btn btn-soft" data-action="toggle-pass" data-id="${entry.ID}">
                ${isShown ? 'Ocultar Senha' : 'Mostrar Senha'}
              </button>
              <button type="button" class="btn btn-primary" data-action="copy-pass" data-id="${entry.ID}">
                Copiar Senha
              </button>
              <button type="button" class="btn btn-outline" data-action="copy-user" data-id="${entry.ID}">
                Copiar Usuário
              </button>
              ${
                hasSite
                  ? `<a href="${siteHref}" target="_blank" rel="noopener noreferrer" class="btn btn-outline">Abrir Site</a>`
                  : `<button type="button" class="btn btn-outline" disabled style="opacity:0.45;cursor:not-allowed;">Sem Site</button>`
              }
              <button type="button" class="btn btn-soft" data-action="edit" data-id="${entry.ID}">
                Editar
              </button>
              <button type="button" class="btn btn-danger" data-action="delete" data-id="${entry.ID}">
                Excluir
              </button>
            </div>
          </article>
        `;
      })
      .join('');
  }

  els.searchInput.addEventListener('input', renderVault);
  els.clearSearchBtn.addEventListener('click', () => {
    els.searchInput.value = '';
    renderVault();
    els.searchInput.focus();
  });

  // ========================
  // ÁREA DE TRANSFERÊNCIA + LIMPEZA AUTOMÁTICA (45s)
  // ========================
  async function copyText(text) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(text);
      return;
    }
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.focus();
    ta.select();
    document.execCommand('copy');
    document.body.removeChild(ta);
  }

  async function copyPasswordWithAutoClear(password) {
    if (!password) {
      showToast('Este registro não possui senha cadastrada.');
      return;
    }
    try {
      await copyText(password);
      showToast('Senha copiada! Área de transferência será limpa em 45s.', 4500);
      clearTimeout(clipboardTimerId);
      clipboardTimerId = setTimeout(async () => {
        try {
          if (navigator.clipboard && navigator.clipboard.writeText) {
            await navigator.clipboard.writeText('');
          }
        } catch {
          // iOS Safari pode restringir writeText em segundo plano; falha silenciosa segura
        }
      }, CLIPBOARD_CLEAR_MS);
    } catch {
      showToast('Não foi possível copiar automaticamente.');
    }
  }

  // Ações nos Cards
  els.vaultList.addEventListener('click', async (e) => {
    const btn = e.target.closest('button[data-action]');
    if (!btn) return;
    const id = Number(btn.dataset.id);
    const action = btn.dataset.action;
    const entry = vaultEntries.find((item) => item.ID === id);
    if (!entry) return;

    if (action === 'toggle-pass') {
      if (visiblePasswords.has(id)) {
        visiblePasswords.delete(id);
      } else {
        visiblePasswords.add(id);
      }
      renderVault();
      return;
    }

    if (action === 'copy-pass') {
      await copyPasswordWithAutoClear(entry.Senha);
      return;
    }

    if (action === 'copy-user') {
      if (!entry.Usuario) {
        showToast('Este registro não possui usuário cadastrado.');
        return;
      }
      try {
        await copyText(entry.Usuario);
        showToast('Usuário copiado!');
      } catch {
        showToast('Não foi possível copiar o usuário.');
      }
      return;
    }

    if (action === 'edit') {
      openEntryModal(entry);
      return;
    }

    if (action === 'delete') {
      const confirmed = await askConfirmation(
        'Excluir Senha',
        `Deseja realmente excluir "${entry.Titulo}" do seu cofre?`
      );
      if (!confirmed) return;
      vaultEntries = vaultEntries.filter((item) => item.ID !== id);
      visiblePasswords.delete(id);
      await saveLocalVault();
      renderVault();
      showToast('Registro excluído.');
    }
  });

  // ========================
  // MODAL DE CADASTRO / EDIÇÃO + GERADOR DE SENHA FORTE
  // ========================
  function generateStrongPassword(length = 16) {
    const upper = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
    const lower = 'abcdefghijklmnopqrstuvwxyz';
    const digits = '0123456789';
    const symbols = '!@#$%^&*()-_=+[]{};:,.?';
    const all = upper + lower + digits + symbols;

    const randomChar = (charset) => {
      const arr = new Uint32Array(1);
      const limit = Math.floor(0x100000000 / charset.length) * charset.length;
      let val;
      do {
        crypto.getRandomValues(arr);
        val = arr[0];
      } while (val >= limit);
      return charset[val % charset.length];
    };

    const chars = [
      randomChar(upper),
      randomChar(lower),
      randomChar(digits),
      randomChar(symbols)
    ];

    while (chars.length < length) {
      chars.push(randomChar(all));
    }

    // Embaralhamento Fisher-Yates seguro
    for (let i = chars.length - 1; i > 0; i--) {
      const arr = new Uint32Array(1);
      crypto.getRandomValues(arr);
      const j = arr[0] % (i + 1);
      [chars[i], chars[j]] = [chars[j], chars[i]];
    }

    return chars.join('');
  }

  function openEntryModal(entry = null) {
    setError(els.entryFormError, '');
    if (entry) {
      els.entryModalTitle.textContent = 'Editar Senha';
      els.entryId.value = String(entry.ID);
      els.entryTitulo.value = entry.Titulo;
      els.entryUsuario.value = entry.Usuario;
      els.entrySenha.value = entry.Senha;
      els.entrySite.value = entry.Site;
      els.entryNotas.value = entry.Notas;
    } else {
      els.entryModalTitle.textContent = 'Nova Senha';
      els.entryId.value = '';
      els.entryForm.reset();
    }
    els.entrySenha.type = 'password';
    els.entryModal.showModal();
  }

  els.addEntryBtn.addEventListener('click', () => openEntryModal(null));

  els.generatePassBtn.addEventListener('click', () => {
    els.entrySenha.value = generateStrongPassword(16);
    els.entrySenha.type = 'text';
    showToast('Senha forte de 16 caracteres gerada!');
  });

  els.entryForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    setError(els.entryFormError, '');

    const titulo = els.entryTitulo.value.trim();
    if (!titulo) {
      setError(els.entryFormError, 'O campo Título é obrigatório.');
      els.entryTitulo.focus();
      return;
    }

    const existingId = els.entryId.value ? Number(els.entryId.value) : null;
    const entryData = normalizeEntry({
      ID: existingId || Date.now(),
      Titulo: titulo,
      Usuario: els.entryUsuario.value.trim(),
      Senha: els.entrySenha.value,
      Site: els.entrySite.value.trim(),
      Notas: els.entryNotas.value.trim()
    });

    if (existingId) {
      const idx = vaultEntries.findIndex((item) => item.ID === existingId);
      if (idx !== -1) {
        vaultEntries[idx] = entryData;
      } else {
        vaultEntries.unshift(entryData);
      }
    } else {
      vaultEntries.unshift(entryData);
    }

    await saveLocalVault();
    els.entryModal.close();
    renderVault();
    showToast(existingId ? 'Senha atualizada!' : 'Senha salva no cofre!');
  });

  // ========================
  // BACKUP CRIPTOGRAFADO NO GOOGLE SHEETS (AES-256-GCM)
  // ========================
  function setBackupStatus(message, isError = false) {
    if (!message) {
      els.backupStatusMsg.textContent = '';
      els.backupStatusMsg.classList.add('hidden');
      els.backupStatusMsg.classList.remove('is-error');
      return;
    }
    els.backupStatusMsg.textContent = message;
    els.backupStatusMsg.classList.remove('hidden');
    els.backupStatusMsg.classList.toggle('is-error', isError);
  }

  function setBackupLoading(loading, text = 'Processando...') {
    els.backupLoading.classList.toggle('hidden', !loading);
    els.backupLoadingText.textContent = text;
    els.uploadBackupBtn.disabled = loading;
    els.downloadBackupBtn.disabled = loading;
  }

  function promptForMasterPassword() {
    if (sessionMasterPassword) {
      return Promise.resolve(sessionMasterPassword);
    }
    return new Promise((resolve) => {
      setError(els.masterPromptError, '');
      els.masterPromptInput.value = '';
      els.masterPromptModal.showModal();

      const cleanup = () => {
        els.masterPromptForm.removeEventListener('submit', onSubmit);
        els.masterPromptCancelBtn.removeEventListener('click', onCancel);
        els.masterPromptModal.removeEventListener('cancel', onCancel);
      };

      const onCancel = () => {
        cleanup();
        if (els.masterPromptModal.open) els.masterPromptModal.close();
        resolve(null);
      };

      const onSubmit = async (e) => {
        e.preventDefault();
        const pwd = els.masterPromptInput.value;
        const ok = await verifyMasterPassword(pwd);
        if (!ok) {
          setError(els.masterPromptError, 'Senha Mestra incorreta.');
          return;
        }
        cleanup();
        els.masterPromptModal.close();
        resolve(pwd);
      };

      els.masterPromptForm.addEventListener('submit', onSubmit);
      els.masterPromptCancelBtn.addEventListener('click', onCancel);
      els.masterPromptModal.addEventListener('cancel', onCancel);
    });
  }

  els.openBackupBtn.addEventListener('click', () => {
    setBackupStatus('');
    setBackupLoading(false);
    els.backupModal.showModal();
  });

  // 1. Fazer Backup na Nuvem (Upload - POST)
  els.uploadBackupBtn.addEventListener('click', async () => {
    setBackupStatus('');
    if (vaultEntries.length === 0) {
      setBackupStatus('Cadastre ao menos 1 senha antes de fazer backup na nuvem.', true);
      return;
    }

    const masterPwd = await promptForMasterPassword();
    if (!masterPwd) return;

    setBackupLoading(true, 'Criptografando e enviando backup...');
    try {
      const dadosCriptografados = await Promise.all(
        vaultEntries.map(async (item) => ({
          ID: item.ID,
          Titulo: await encryptFieldForCloud(item.Titulo, masterPwd),
          Usuario: await encryptFieldForCloud(item.Usuario, masterPwd),
          Senha: await encryptFieldForCloud(item.Senha, masterPwd),
          Site: await encryptFieldForCloud(item.Site, masterPwd),
          Notas: await encryptFieldForCloud(item.Notas, masterPwd)
        }))
      );

      const response = await fetch(BACKUP_URL, {
        method: 'POST',
        redirect: 'follow',
        headers: { 'Content-Type': 'text/plain;charset=utf-8' },
        body: JSON.stringify(dadosCriptografados)
      });

      if (!response.ok) {
        throw new Error(`Erro HTTP ${response.status}`);
      }

      setBackupStatus(
        `Backup concluído com sucesso! ${dadosCriptografados.length} registro(s) criptografado(s) enviado(s).`
      );
      showToast('Backup na nuvem concluído!');
    } catch (err) {
      setBackupStatus('Falha ao enviar backup: ' + err.message, true);
    } finally {
      setBackupLoading(false);
    }
  });

  // 2. Restaurar Backup da Nuvem (Download - GET)
  els.downloadBackupBtn.addEventListener('click', async () => {
    setBackupStatus('');
    const confirmed = await askConfirmation(
      'Restaurar Backup da Nuvem',
      'Isso substituirá todas as senhas salvas localmente neste aparelho pelos dados da nuvem. Deseja continuar?'
    );
    if (!confirmed) return;

    const masterPwd = await promptForMasterPassword();
    if (!masterPwd) return;

    setBackupLoading(true, 'Baixando e descriptografando backup...');
    try {
      const response = await fetch(BACKUP_URL, { method: 'GET', redirect: 'follow' });
      if (!response.ok) {
        throw new Error(`Erro HTTP ${response.status}`);
      }

      const rawJson = await response.json();
      const rows = Array.isArray(rawJson)
        ? rawJson
        : Array.isArray(rawJson?.data)
        ? rawJson.data
        : Array.isArray(rawJson?.records)
        ? rawJson.records
        : null;

      if (!rows) {
        throw new Error('Formato de resposta inesperado da planilha.');
      }

      if (rows.length === 0) {
        setBackupStatus('Nenhum registro encontrado no backup da nuvem.', true);
        return;
      }

      const decryptedEntries = [];
      try {
        for (let i = 0; i < rows.length; i++) {
          const row = rows[i];
          decryptedEntries.push(
            normalizeEntry(
              {
                ID: row.ID,
                Titulo: await decryptFieldFromCloud(row.Titulo, masterPwd),
                Usuario: await decryptFieldFromCloud(row.Usuario, masterPwd),
                Senha: await decryptFieldFromCloud(row.Senha, masterPwd),
                Site: await decryptFieldFromCloud(row.Site, masterPwd),
                Notas: await decryptFieldFromCloud(row.Notas, masterPwd)
              },
              Date.now() + i
            )
          );
        }
      } catch {
        setBackupStatus(
          'A Senha Mestra não confere com a usada neste backup. Nenhum dado local foi alterado.',
          true
        );
        return;
      }

      vaultEntries = decryptedEntries;
      visiblePasswords.clear();
      await saveLocalVault();
      renderVault();
      setBackupStatus(
        `Restauração concluída! ${vaultEntries.length} senha(s) restaurada(s) com sucesso.`
      );
      showToast('Backup restaurado com sucesso!');
    } catch (err) {
      setBackupStatus('Erro ao restaurar backup: ' + err.message, true);
    } finally {
      setBackupLoading(false);
    }
  });

  // ========================
  // AJUSTES E CONFIRMAÇÕES
  // ========================
  async function refreshSettingsView() {
    const bioAvailable = await isPlatformAuthenticatorAvailable();
    const bioEnabled = isBiometricEnabled();

    if (!bioAvailable) {
      els.biometricSettingStatus.textContent = 'Não disponível neste dispositivo/navegador.';
      els.toggleBiometricBtn.disabled = true;
      els.toggleBiometricBtn.textContent = 'Indisponível';
    } else if (bioEnabled) {
      els.biometricSettingStatus.textContent = 'Ativado para desbloqueio rápido.';
      els.toggleBiometricBtn.disabled = false;
      els.toggleBiometricBtn.textContent = 'Desativar';
    } else {
      els.biometricSettingStatus.textContent = 'Desativado no momento.';
      els.toggleBiometricBtn.disabled = false;
      els.toggleBiometricBtn.textContent = 'Ativar';
    }
  }

  els.openSettingsBtn.addEventListener('click', async () => {
    await refreshSettingsView();
    els.settingsModal.showModal();
  });

  els.toggleBiometricBtn.addEventListener('click', async () => {
    if (isBiometricEnabled()) {
      await clearBiometricStorage();
      await refreshSettingsView();
      showToast('Face ID / Touch ID desativado.');
      return;
    }

    try {
      await registerBiometric(sessionVaultKey);
      await refreshSettingsView();
      showToast('Face ID / Touch ID ativado!');
    } catch (err) {
      showToast(err.message || 'Não foi possível ativar biometria.', 4000);
    }
  });

  els.lockNowBtn.addEventListener('click', () => {
    lockVault();
  });

  els.resetVaultBtn.addEventListener('click', async () => {
    const confirmed = await askConfirmation(
      'Redefinir Cofre Local',
      'Atenção: todos os dados locais deste aparelho serão apagados permanentemente. Certifique-se de ter feito backup na nuvem antes!'
    );
    if (!confirmed) return;

    localStorage.removeItem(STORAGE_KEYS.VERIFIER);
    localStorage.removeItem(STORAGE_KEYS.VAULT_SALT);
    localStorage.removeItem(STORAGE_KEYS.VAULT_DATA);
    await clearBiometricStorage();
    lockVault();
    initSetupScreen();
    showToast('Cofre local redefinido.');
  });

  function askConfirmation(title, message) {
    return new Promise((resolve) => {
      els.confirmTitle.textContent = title;
      els.confirmMessage.textContent = message;
      els.confirmModal.showModal();

      const cleanup = () => {
        els.confirmOkBtn.removeEventListener('click', onOk);
        els.confirmCancelBtn.removeEventListener('click', onCancel);
        els.confirmModal.removeEventListener('cancel', onCancel);
      };

      const onOk = () => {
        cleanup();
        els.confirmModal.close();
        resolve(true);
      };

      const onCancel = () => {
        cleanup();
        if (els.confirmModal.open) els.confirmModal.close();
        resolve(false);
      };

      els.confirmOkBtn.addEventListener('click', onOk);
      els.confirmCancelBtn.addEventListener('click', onCancel);
      els.confirmModal.addEventListener('cancel', onCancel);
    });
  }

  // Botões genéricos de fechar modal e alternar visibilidade de senha
  document.addEventListener('click', (e) => {
    const closeBtn = e.target.closest('[data-close]');
    if (closeBtn) {
      const modal = document.getElementById(closeBtn.dataset.close);
      if (modal && modal.open) modal.close();
      return;
    }

    const toggleBtn = e.target.closest('.toggle-vis-btn');
    if (toggleBtn) {
      const input = document.getElementById(toggleBtn.dataset.target);
      if (input) {
        input.type = input.type === 'password' ? 'text' : 'password';
      }
    }
  });

  // ========================
  // INICIALIZAÇÃO + SERVICE WORKER
  // ========================
  function registerServiceWorker() {
    if ('serviceWorker' in navigator) {
      window.addEventListener('load', () => {
        navigator.serviceWorker.register('./sw.js').catch(() => {
          // Falha silenciosa caso esteja em contexto não-HTTPS fora de localhost
        });
      });
    }
  }

  async function initApp() {
    registerServiceWorker();
    if (!isConfigured()) {
      await initSetupScreen();
    } else {
      lockVault();
    }
  }

  initApp();
})();
