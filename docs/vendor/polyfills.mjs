/* Math.sumPrecise (ES2025) is used by pdf.js 6.x to add integer font-table sizes;
   a plain sum is exact for those values. Older Safari / Chrome do not ship it yet. */
if (typeof Math.sumPrecise !== 'function') {
  Math.sumPrecise = function (items) {
    let s = 0;
    for (const v of items) s += v;
    return s;
  };
}
