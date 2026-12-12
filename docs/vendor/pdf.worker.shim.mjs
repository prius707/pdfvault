/* PDFVault: load the pdf.js worker with an ES2025 polyfill applied first.
   Module requests evaluate in source order, so polyfills.mjs runs before the worker.
   Re-exporting keeps pdf.js's in-thread "fake worker" fallback working too. */
import './polyfills.mjs';
export * from './pdf.worker.min.mjs';
