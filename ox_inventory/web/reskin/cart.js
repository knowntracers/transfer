// Shop cart, injected into the compiled bundle by patch.js (it uses the bundle's minified names:
// x = React, z = jsx runtime, yr = drop hook, $l = useSelector, Sl = NUI fetch, Zl = store, hl = item data, Ml = image url, ru = locale).
// Drag shop items into the cart, pick bank or cash, then Purchase Now buys each line into a free player slot.
__invCart=({shop})=>{
  const [cart, setCart] = (0,x.useState)([]);
  const [pay, setPay] = (0,x.useState)('bank');
  const [busy, setBusy] = (0,x.useState)(false);
  const amount = $l(s => s.inventory.itemAmount);

  (0,x.useEffect)(() => setCart([]), [shop.id]);

  const add = (slot, n) => setCart(c => {
    const item = shop.items[slot - 1];
    const i = c.findIndex(l => l.slot === slot);
    const cur = i < 0 ? 0 : c[i].count;
    const next = item.count !== undefined ? Math.min(cur + n, item.count) : cur + n;
    if (next <= 0) return c.filter(l => l.slot !== slot);
    if (i < 0) return [...c, { slot, count: next }];
    const copy = c.slice();
    copy[i] = { slot, count: next };
    return copy;
  });

  const [{ isOver }, drop] = yr(() => ({
    accept: 'SLOT',
    collect: m => ({ isOver: m.isOver() && m.canDrop() }),
    canDrop: d => d.inventory === 'shop',
    drop: d => {
      const item = shop.items[d.item.slot - 1];
      if (item && item.name && item.count !== 0) add(d.item.slot, Math.max(1, amount || 1));
    },
  }), [shop.items, amount]);

  const lines = cart.map(l => ({ ...l, item: shop.items[l.slot - 1] })).filter(l => l.item && l.item.name);
  const isCash = l => !l.item.currency || l.item.currency === 'money';
  const money = n => `${n.toLocaleString('en-us')}${ru.$ || '$'}`;
  const price = (l, n) => isCash(l) ? money(n) : `${n.toLocaleString('en-us')} ${hl[l.item.currency]?.label || l.item.currency}`;
  const total = lines.reduce((t, l) => t + (isCash(l) ? (l.item.price || 0) * l.count : 0), 0);

  const purchase = async () => {
    if (busy || !lines.length) return;
    setBusy(true);
    const left = [];
    const claimed = new Set();
    for (const l of lines) {
      const inv = Zl.getState().inventory.leftInventory.items;
      const stacks = hl[l.item.name]?.stack !== false && !l.item.metadata;
      const free = s => !claimed.has(s.slot) && !s.name;
      const target =
        (stacks && inv.find(s => s.name === l.item.name && (!s.metadata || !Object.keys(s.metadata).length))) ||
        inv.find(s => s.slot > 5 && free(s)) ||
        inv.find(free);
      if (!target) { left.push(l); continue; }
      if (!target.name) claimed.add(target.slot);
      const ok = await Sl('buyItem', { fromSlot: l.slot, toSlot: target.slot, fromType: 'shop', toType: 'player', count: l.count, payment: pay }).catch(() => false);
      if (ok === false) left.push(l);
    }
    setCart(left.map(({ slot, count }) => ({ slot, count })));
    setBusy(false);
  };

  const btn = (key, icon, label) => (0,z.jsxs)('button', {
    className: `inv-pay-btn${pay === key ? ' active' : ''}`, onClick: () => setPay(key), children: [__invIco(icon), label],
  });

  return (0,z.jsxs)('div', { className: 'inv-cart', children: [
    (0,z.jsx)(__invHdr, { icon: 'cart', title: 'My Cart', sub: 'Pay for your items here.',
      weight: lines.length > 0 && (0,z.jsxs)('button', { className: 'inv-cart-clear', onClick: () => setCart([]), children: [__invIco('trash'), 'Clear Cart'] }) }),
    (0,z.jsx)('div', { ref: drop, className: `inv-cart-drop${isOver ? ' over' : ''}${lines.length ? '' : ' empty'}`,
      children: lines.length
        ? lines.map(l => (0,z.jsxs)('div', { className: 'inv-cart-line', children: [
            (0,z.jsx)('div', { className: 'inv-cart-img', style: { backgroundImage: `url(${Ml(l.item)})` } }),
            (0,z.jsxs)('div', { className: 'inv-cart-name', children: [
              (0,z.jsx)('b', { children: l.item.metadata?.label || hl[l.item.name]?.label || l.item.name }),
              (0,z.jsx)('span', { children: `${price(l, l.item.price || 0)} each` }),
            ] }),
            (0,z.jsxs)('div', { className: 'inv-cart-qty', children: [
              (0,z.jsx)('button', { onClick: () => add(l.slot, -1), children: '−' }),
              (0,z.jsx)('span', { children: l.count }),
              (0,z.jsx)('button', { onClick: () => add(l.slot, 1), children: '+' }),
            ] }),
            (0,z.jsx)('div', { className: 'inv-cart-sum', children: price(l, (l.item.price || 0) * l.count) }),
            (0,z.jsx)('button', { className: 'inv-cart-x', onClick: () => add(l.slot, -l.count), children: __invIco('trash') }),
          ] }, l.slot))
        : [
            (0,z.jsx)('div', { className: 'inv-cart-empty-icon', children: __invIco('dragI') }, 'i'),
            (0,z.jsx)('p', { children: 'Drag items here to add them to your shopping cart' }, 'p'),
          ],
    }),
    (0,z.jsxs)('div', { className: 'inv-cart-footer', children: [
      btn('bank', 'bank', 'Pay via Bank'),
      btn('cash', 'cash', 'Pay via Cash'),
      (0,z.jsxs)('button', { className: 'inv-buy-btn', disabled: busy || !lines.length, onClick: purchase, children: [
        __invIco('buy'), busy ? 'Purchasing…' : 'Purchase Now', total > 0 && (0,z.jsx)('span', { children: money(total) }),
      ] }),
    ] }),
  ] });
}
