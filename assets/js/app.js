/**
 * Generador de Contraseñas Seguras
 * Vanilla JavaScript — sin dependencias externas
 */

'use strict';

/* ============================================================
   CONJUNTOS DE CARACTERES
   ============================================================ */
const CHARSET = {
  uppercase: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
  lowercase: 'abcdefghijklmnopqrstuvwxyz',
  numbers:   '0123456789',
  symbols:   '!@#$%^&*()-_=+[]{}|;:,.<>?',
};

/* ============================================================
   REFERENCIAS AL DOM
   ============================================================ */
const passwordOutput    = document.getElementById('password-output');
const btnGenerate       = document.getElementById('btn-generate');
const btnCopy           = document.getElementById('btn-copy');
const copyLabel         = document.getElementById('copy-label');
const toggleVisibility  = document.getElementById('toggle-visibility');
const eyeIcon           = document.getElementById('eye-icon');
const lengthSlider      = document.getElementById('length-slider');
const lengthValue       = document.getElementById('length-value');
const chkUppercase      = document.getElementById('chk-uppercase');
const chkLowercase      = document.getElementById('chk-lowercase');
const chkNumbers        = document.getElementById('chk-numbers');
const chkSymbols        = document.getElementById('chk-symbols');
const strengthBars      = document.querySelectorAll('.strength-bar');
const strengthLabel     = document.getElementById('strength-label');
const warningMsg        = document.getElementById('warning-msg');
const toast             = document.getElementById('toast');
const optionsForm       = document.getElementById('options-form');

/* ============================================================
   ESTADO INTERNO
   ============================================================ */
let toastTimer = null;

/* ============================================================
   UTILIDADES
   ============================================================ */

/**
 * Devuelve un entero aleatorio seguro en el rango [0, max).
 * Usa crypto.getRandomValues para mayor seguridad.
 * @param {number} max
 * @returns {number}
 */
function randomInt(max) {
  const array = new Uint32Array(1);
  window.crypto.getRandomValues(array);
  return array[0] % max;
}

/**
 * Mezcla un array en sitio (Fisher-Yates) usando crypto.
 * @param {Array} arr
 */
function shuffleArray(arr) {
  for (let i = arr.length - 1; i > 0; i--) {
    const j = randomInt(i + 1);
    [arr[i], arr[j]] = [arr[j], arr[i]];
  }
}

/* ============================================================
   LÓGICA PRINCIPAL
   ============================================================ */

/**
 * Construye el pool de caracteres según las opciones activas.
 * Garantiza que al menos un carácter de cada tipo seleccionado
 * esté presente en la contraseña.
 * @returns {{ pool: string, required: string[] } | null}
 */
function buildCharPool() {
  const activeTypes = [];

  if (chkUppercase.checked) activeTypes.push(CHARSET.uppercase);
  if (chkLowercase.checked) activeTypes.push(CHARSET.lowercase);
  if (chkNumbers.checked)   activeTypes.push(CHARSET.numbers);
  if (chkSymbols.checked)   activeTypes.push(CHARSET.symbols);

  if (activeTypes.length === 0) return null;

  const pool = activeTypes.join('');

  // Un carácter obligatorio de cada tipo activo (para cumplir requisitos)
  const required = activeTypes.map((charset) => charset[randomInt(charset.length)]);

  return { pool, required };
}

/**
 * Genera la contraseña con la longitud y opciones actuales.
 * @returns {string}
 */
function generatePassword() {
  const length = parseInt(lengthSlider.value, 10);
  const result = buildCharPool();

  if (!result) return '';

  const { pool, required } = result;
  const chars = [...required];

  // Rellena el resto de la contraseña con caracteres aleatorios del pool
  for (let i = required.length; i < length; i++) {
    chars.push(pool[randomInt(pool.length)]);
  }

  // Mezcla para que los caracteres obligatorios no estén siempre al inicio
  shuffleArray(chars);

  return chars.join('');
}

/**
 * Calcula la entropía aproximada (bits) para medir la fortaleza.
 * @param {string} password
 * @returns {{ level: string, score: number }} level: 'weak'|'fair'|'good'|'strong'
 */
function evaluateStrength(password) {
  if (!password) return { level: '', score: 0 };

  const len = password.length;
  let poolSize = 0;

  if (/[A-Z]/.test(password))                 poolSize += 26;
  if (/[a-z]/.test(password))                 poolSize += 26;
  if (/[0-9]/.test(password))                 poolSize += 10;
  if (/[^A-Za-z0-9]/.test(password))          poolSize += 32;

  const entropy = len * Math.log2(poolSize || 1);

  let level, score;

  if (entropy < 40)       { level = 'weak';   score = 1; }
  else if (entropy < 60)  { level = 'fair';   score = 2; }
  else if (entropy < 100) { level = 'good';   score = 3; }
  else                    { level = 'strong'; score = 4; }

  return { level, score };
}

/* ============================================================
   ACTUALIZACIÓN DE LA UI
   ============================================================ */

/**
 * Renderiza el indicador de fortaleza (barras + etiqueta).
 * @param {string} password
 */
function renderStrength(password) {
  const { level, score } = evaluateStrength(password);

  const labels = {
    '':       '—',
    weak:     'Débil',
    fair:     'Regular',
    good:     'Buena',
    strong:   'Fuerte',
  };

  // Limpia clases de barras
  strengthBars.forEach((bar) => {
    bar.className = 'strength-bar';
  });

  // Activa las barras según el score
  for (let i = 0; i < score; i++) {
    strengthBars[i].classList.add(`active-${level}`);
  }

  // Etiqueta de texto
  strengthLabel.textContent = labels[level] ?? '—';
  strengthLabel.className = `strength-label${level ? ' ' + level : ''}`;
}

/**
 * Muestra una notificación temporal en el toast.
 * @param {string} message
 */
function showToast(message) {
  // Limpia el timer anterior si lo hay
  if (toastTimer) clearTimeout(toastTimer);

  toast.textContent = message;
  toast.classList.add('visible');

  toastTimer = setTimeout(() => {
    toast.classList.remove('visible');
  }, 2200);
}

/**
 * Muestra u oculta el mensaje de advertencia.
 * @param {boolean} visible
 */
function toggleWarning(visible) {
  warningMsg.hidden = !visible;
}

/**
 * Ciclo completo: generar → renderizar fortaleza.
 */
function handleGenerate() {
  const hasOptions =
    chkUppercase.checked ||
    chkLowercase.checked ||
    chkNumbers.checked   ||
    chkSymbols.checked;

  if (!hasOptions) {
    toggleWarning(true);
    passwordOutput.value = '';
    renderStrength('');
    return;
  }

  toggleWarning(false);
  const pwd = generatePassword();
  passwordOutput.value = pwd;
  renderStrength(pwd);
}

/* ============================================================
   EVENTOS
   ============================================================ */

// Generar contraseña
btnGenerate.addEventListener('click', (event) => {
  event.preventDefault();
  handleGenerate();
});

// Copiar al portapapeles
btnCopy.addEventListener('click', (event) => {
  event.preventDefault();

  const pwd = passwordOutput.value.trim();

  if (!pwd) {
    showToast('⚠️ Genera una contraseña primero.');
    return;
  }

  navigator.clipboard.writeText(pwd).then(() => {
    showToast('✅ ¡Contraseña copiada!');
    copyLabel.textContent = '¡Copiada!';
    setTimeout(() => { copyLabel.textContent = 'Copiar'; }, 2200);
  }).catch(() => {
    showToast('❌ No se pudo copiar. Copia manualmente.');
  });
});

// Mostrar / Ocultar contraseña
toggleVisibility.addEventListener('click', (event) => {
  event.preventDefault();
  const isHidden = passwordOutput.type === 'password';
  passwordOutput.type = isHidden ? 'text' : 'password';
  eyeIcon.textContent = isHidden ? '🙈' : '👁️';
  toggleVisibility.setAttribute('aria-label',
    isHidden ? 'Ocultar contraseña' : 'Mostrar contraseña');
});

// Slider de longitud
lengthSlider.addEventListener('input', () => {
  lengthValue.textContent = lengthSlider.value;
  lengthSlider.setAttribute('aria-valuenow', lengthSlider.value);
  // Regenera si ya hay contraseña
  if (passwordOutput.value) handleGenerate();
});

// Cambio en cualquier checkbox → regenerar si hay contraseña
[chkUppercase, chkLowercase, chkNumbers, chkSymbols].forEach((chk) => {
  chk.addEventListener('change', () => {
    if (passwordOutput.value) handleGenerate();
    // Si ya no hay opciones activas, mostramos advertencia
    const hasAny = chkUppercase.checked || chkLowercase.checked ||
                   chkNumbers.checked   || chkSymbols.checked;
    toggleWarning(!hasAny);
  });
});

// Prevenir submit por defecto del formulario
optionsForm.addEventListener('submit', (event) => {
  event.preventDefault();
});

/* ============================================================
   INICIALIZACIÓN
   ============================================================ */
(function init() {
  // Genera una contraseña al cargar la página
  handleGenerate();
})();
