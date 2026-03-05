import { startAuthentication, startRegistration } from '@simplewebauthn/browser';

type CoprocMocks = {
  startRegistration?: (options: unknown) => Promise<unknown>;
  startAuthentication?: (options: unknown) => Promise<unknown>;
};

declare global {
  interface Window {
    __coprocMocks?: CoprocMocks;
  }
}

const registerBtn = document.getElementById('registerBtn') as HTMLButtonElement;
const executeBtn = document.getElementById('executeBtn') as HTMLButtonElement;
const refreshBtn = document.getElementById('refreshBtn') as HTMLButtonElement;
const statusEl = document.getElementById('status') as HTMLElement;

function setStatus(payload: unknown, isError = false): void {
  statusEl.classList.toggle('error', isError);
  statusEl.textContent = JSON.stringify(payload, null, 2);
}

async function readJson(path: string): Promise<any> {
  const response = await fetch(path);
  const data = await response.json();
  if (!response.ok || data.ok === false) {
    throw new Error(data.error ?? `Request failed: ${path}`);
  }
  return data;
}

async function postJson(path: string, body: unknown): Promise<any> {
  const response = await fetch(path, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body)
  });
  const data = await response.json();
  if (!response.ok || data.ok === false) {
    throw new Error(data.error ?? `Request failed: ${path}`);
  }
  return data;
}

async function onRegister(): Promise<void> {
  registerBtn.disabled = true;
  executeBtn.disabled = true;
  try {
    const { options } = await readJson('/webauthn/register/options');

    const registration = window.__coprocMocks?.startRegistration
      ? await window.__coprocMocks.startRegistration(options)
      : await startRegistration({ optionsJSON: options });

    const result = await postJson('/webauthn/register/verify', { credential: registration });
    setStatus({ message: 'Passkey registered', result });
  } catch (error) {
    setStatus({ error: error instanceof Error ? error.message : String(error) }, true);
  } finally {
    registerBtn.disabled = false;
    executeBtn.disabled = false;
  }
}

async function onExecute(): Promise<void> {
  registerBtn.disabled = true;
  executeBtn.disabled = true;
  try {
    const { options } = await readJson('/webauthn/auth/options');

    const assertion = window.__coprocMocks?.startAuthentication
      ? await window.__coprocMocks.startAuthentication(options)
      : await startAuthentication({ optionsJSON: options });

    const result = await postJson('/webauthn/auth/execute', { credential: assertion });
    setStatus({ message: 'Execute submitted', result });
  } catch (error) {
    setStatus({ error: error instanceof Error ? error.message : String(error) }, true);
  } finally {
    registerBtn.disabled = false;
    executeBtn.disabled = false;
  }
}

async function onRefresh(): Promise<void> {
  try {
    const cfg = await readJson('/config');
    setStatus({ message: 'Server config', cfg });
  } catch (error) {
    setStatus({ error: error instanceof Error ? error.message : String(error) }, true);
  }
}

registerBtn.addEventListener('click', () => {
  void onRegister();
});
executeBtn.addEventListener('click', () => {
  void onExecute();
});
refreshBtn.addEventListener('click', () => {
  void onRefresh();
});

void onRefresh();
