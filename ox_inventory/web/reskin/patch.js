// Applies the purple reskin to the compiled ox_inventory UI.
// Usage (from the ox_inventory folder):  node web/reskin/patch.js
// Always patches from web/build_original, so it is safe to run repeatedly.
// Seasonal: hanging Christmas lights. Set to false and re-run to turn it off.
const CHRISTMAS = true;

const fs = require('fs');
const path = require('path');

const root = path.join(__dirname, '..');
const orig = path.join(root, 'build_original');
const out = path.join(root, 'build');

let js = fs.readFileSync(path.join(orig, 'index.js'), 'utf8');

function replaceOnce(find, replacement) {
  const first = js.indexOf(find);
  if (first === -1) throw new Error('Anchor not found: ' + find.slice(0, 80));
  if (js.indexOf(find, first + 1) !== -1) throw new Error('Anchor not unique: ' + find.slice(0, 80));
  js = js.slice(0, first) + replacement + js.slice(first + find.length);
}

function replaceBetween(start, end, replacement) {
  const a = js.indexOf(start);
  if (a === -1) throw new Error('Start anchor not found: ' + start);
  const b = js.indexOf(end, a);
  if (b === -1) throw new Error('End anchor not found: ' + end);
  js = js.slice(0, a) + replacement + js.slice(b);
}

// ---------- icons + section header + weight ring + inventory panel ----------
const icons = `__invP={flame:\`M12 2c.6 3.2 4.8 5.4 4.8 10.6A4.8 4.8 0 0 1 7.2 12.6c0-2.3 1-3.9 2.4-5 .1 1.8.9 3 2.1 3.5C11.4 7.6 11.7 4.9 12 2z\`,person:\`M12 12.2a4.6 4.6 0 1 0 0-9.2 4.6 4.6 0 0 0 0 9.2zM3.5 21c0-4.2 3.8-7.3 8.5-7.3s8.5 3.1 8.5 7.3z\`,ground:\`M12 2.5l4.2 4.2-1.4 1.4L13 6.3V12h-2V6.3L9.2 8.1 7.8 6.7zM3 10h4v2H5.3l1.5 7.5h10.4l1.5-7.5H17v-2h4l-2.2 11.2a1 1 0 0 1-1 .8H6.2a1 1 0 0 1-1-.8z\`,weight:\`M9 3h6a3.2 3.2 0 0 1 3 4.3l-.5 1.3A7.5 7.5 0 1 1 6.5 8.6L6 7.3A3.2 3.2 0 0 1 9 3zm0 2a1.2 1.2 0 0 0-1.1 1.6l.4 1.1A7.5 7.5 0 0 1 12 7a7.5 7.5 0 0 1 3.7.7l.4-1.1A1.2 1.2 0 0 0 15 5z\`,hand:\`M8.5 11.5V4.8a1.5 1.5 0 0 1 3 0V10h.6V3.5a1.5 1.5 0 0 1 3 0V10h.6V5a1.5 1.5 0 0 1 3 0v9.5A7.5 7.5 0 0 1 11.2 22h-.6a6.5 6.5 0 0 1-5-2.4L2.4 15.4a1.6 1.6 0 0 1 2.4-2.1l2.2 2V7.5a1.5 1.5 0 0 1 3 0z\`,give:\`M10 2.5h6a1 1 0 0 1 1 1V9a1 1 0 0 1-1 1h-6a1 1 0 0 1-1-1V3.5a1 1 0 0 1 1-1zM13 2.5v3M2.5 13.5h2.5v7.5H2.5zM5 14.5h4.4l3.1 1.5h3a1.5 1.5 0 0 1 0 3H11.5M5 19.8l6.6 1.6 8.6-4.3a1.5 1.5 0 0 0-1.4-2.7l-3.6 1.8\`,drop:\`M11 3h2v10.2l3.6-3.6 1.4 1.4-6 6-6-6 1.4-1.4 3.6 3.6zM4 19h16v2H4z\`,mouse:\`M12 2a6 6 0 0 1 6 6v8a6 6 0 0 1-12 0V8a6 6 0 0 1 6-6zm-1 2.1A4 4 0 0 0 8 8v2h3zM8 12v4a4 4 0 0 0 8 0v-4z\`,mouseR:\`M12 2a6 6 0 0 0-6 6v8a6 6 0 0 0 12 0V8a6 6 0 0 0-6-6zm1 2.1A4 4 0 0 1 16 8v2h-3zM16 12v4a4 4 0 0 1-8 0v-4z\`,store:\`M4 3h16l1.2 5.2A2.9 2.9 0 0 1 16.4 10.4 3 3 0 0 1 12 11a3 3 0 0 1-4.4-.6A2.9 2.9 0 0 1 2.8 8.2zM4.5 12.8V21h15v-8.2M10 21v-5h4v5\`,cart:\`M2 3.5h2.6l2.5 11a1 1 0 0 0 1 .8h9.3a1 1 0 0 0 1-.8l1.7-7.3H6M9 21a1.4 1.4 0 1 0 0-2.8A1.4 1.4 0 0 0 9 21zm8.6 0a1.4 1.4 0 1 0 0-2.8 1.4 1.4 0 0 0 0 2.8z\`,trash:\`M4 7h16M9 7V4.5h6V7M6.2 7l.9 13h9.8l.9-13M10 11v5.5M14 11v5.5\`,bank:\`M3 9.5L12 4l9 5.5M4 20.5h16M5.5 10.5v6.5M10 10.5v6.5M14 10.5v6.5M18.5 10.5v6.5\`,cash:\`M2.5 6.5h19v11h-19zM12 9.5a2.5 2.5 0 1 0 0 5 2.5 2.5 0 0 0 0-5zM5.5 9.5v5M18.5 9.5v5\`,buy:\`M12 2.5a9.5 9.5 0 1 0 0 19 9.5 9.5 0 0 0 0-19zM15 8.8c-.6-.9-1.7-1.4-3-1.4-1.7 0-3 .8-3 2.1 0 3 6 1.7 6 4.7 0 1.3-1.3 2.2-3 2.2-1.4 0-2.6-.5-3.2-1.5M12 5.5v13\`,dragI:\`M10 13.5V7a1.5 1.5 0 0 1 3 0v5.2l4 .9a2 2 0 0 1 1.6 2.3l-.9 5.1H11l-3.8-4.3a1.4 1.4 0 0 1 2-2zM5 2.5v7M3 4.5l2-2 2 2M3 7.5l2 2 2-2\`,gear:\`M10.3 2h3.4l.5 2.6 1.9.8 2.2-1.5 2.4 2.4-1.5 2.2.8 1.9 2.6.5v3.4l-2.6.5-.8 1.9 1.5 2.2-2.4 2.4-2.2-1.5-1.9.8-.5 2.6h-3.4l-.5-2.6-1.9-.8-2.2 1.5-2.4-2.4 1.5-2.2-.8-1.9L2 13.7v-3.4l2.6-.5.8-1.9-1.5-2.2 2.4-2.4 2.2 1.5 1.9-.8zM12 8.5a3.5 3.5 0 1 0 0 7 3.5 3.5 0 0 0 0-7z\`},__invIco=e=>/^(give|store|cart|trash|bank|cash|buy|dragI)$/.test(e)?(0,z.jsx)(\`svg\`,{viewBox:\`0 0 24 24\`,fill:\`none\`,stroke:\`currentColor\`,strokeWidth:1.9,strokeLinecap:\`round\`,strokeLinejoin:\`round\`,children:(0,z.jsx)(\`path\`,{d:__invP[e]})}):(0,z.jsx)(\`svg\`,{viewBox:\`0 0 24 24\`,fill:\`currentColor\`,children:(0,z.jsx)(\`path\`,{d:__invP[e],fillRule:\`evenodd\`})})`;

const header = `__invHdr=({icon:e,title:t,sub:n,weight:r})=>(0,z.jsxs)(\`div\`,{className:\`inv-section-header\`,children:[(0,z.jsxs)(\`div\`,{className:\`inv-section-title\`,children:[(0,z.jsx)(\`div\`,{className:\`inv-section-icon\`,children:__invIco(e)}),(0,z.jsxs)(\`div\`,{children:[(0,z.jsx)(\`h2\`,{children:t}),(0,z.jsx)(\`span\`,{children:n})]})]}),r]})`;

const weight = `__invWt=({weight:e,max:t})=>{let n=t?Math.min(e/t,1):0,r=2*Math.PI*16;return(0,z.jsxs)(\`div\`,{className:\`inv-weight\`,children:[(0,z.jsxs)(\`div\`,{className:\`inv-weight-text\`,children:[(0,z.jsx)(\`span\`,{children:\`\${+(e/1e3).toFixed(1)}KG/\`}),(0,z.jsx)(\`span\`,{children:\`\${+(t/1e3).toFixed(1)}KG\`})]}),(0,z.jsxs)(\`div\`,{className:\`inv-weight-ring\`,children:[(0,z.jsxs)(\`svg\`,{viewBox:\`0 0 40 40\`,children:[(0,z.jsx)(\`circle\`,{cx:20,cy:20,r:16,className:\`inv-weight-track\`}),(0,z.jsx)(\`circle\`,{cx:20,cy:20,r:16,className:\`inv-weight-fill\`,style:{strokeDasharray:r,strokeDashoffset:r*(1-n)}})]}),__invIco(\`weight\`)]})]})}`;

const panel = `Mh=({inventory:e})=>{let t=(0,x.useMemo)(()=>e.maxWeight===void 0?0:Math.floor(Al(e.items)*1e3)/1e3,[e.maxWeight,e.items]),[n,r]=(0,x.useState)(0),i=(0,x.useRef)(null),{ref:a,entry:o}=Ah({threshold:.5}),s=$l(e=>e.inventory.isBusy);(0,x.useEffect)(()=>{o&&o.isIntersecting&&r(e=>++e)},[o]);let c=e.type===\`player\`,l=c?e.items.slice(0,5):[],u=c?e.items.slice(5):e.items,d=(t,r)=>(0,z.jsx)(kh,{item:t,ref:r===(n+1)*jh-1?a:null,inventoryType:e.type,inventoryGroups:e.groups,inventoryId:e.id},\`\${e.type}-\${e.id}-\${t.slot}\`),f=e.maxWeight?(0,z.jsx)(__invWt,{weight:t,max:e.maxWeight}):null,p=e.type===\`drop\`||e.type===\`newdrop\`,h=e.type===\`shop\`;return(0,z.jsxs)(\`div\`,{className:\`inventory-grid-wrapper \${c?\`inv-left\`:\`inv-right\`}\${h?\` inv-shop\`:\`\`}\`,style:{pointerEvents:s?\`none\`:\`auto\`},children:[c&&(0,z.jsx)(__invHdr,{icon:\`flame\`,title:\`Quickslot\`,sub:\`Drag your items here to use them fast.\`}),c&&(0,z.jsx)(\`div\`,{className:\`inv-quick-row\`,children:l.map(e=>d(e,-1))}),(0,z.jsx)(__invHdr,{icon:c?\`person\`:h?\`store\`:\`ground\`,title:c?\`Player Inventory\`:p?\`Ground\`:h?\`Store\`:e.label||\`Storage\`,sub:c?\`Items on your character.\`:p?\`Items near you.\`:h?e.label||\`Items for sale.\`:e.type===\`crafting\`?\`Craft items here.\`:\`Items in this storage.\`,weight:h?null:f}),(0,z.jsx)(\`div\`,{className:\`inventory-grid-container\`,ref:i,children:u.slice(0,(n+1)*jh).map(d)}),h&&(0,z.jsx)(__invCart,{shop:e})]})}`;

// ---------- shop cart (web/reskin/cart.js) ----------
const cart = fs.readFileSync(path.join(__dirname, 'cart.js'), 'utf8').replace(/^\/\/.*\r?\n/gm, '').trim();

// ---------- christmas: string lights in swags ----------
const xmas = `__invXmas=()=>{let e=(0,x.useMemo)(()=>{let e=[],t=\`M0 6\`,n=6,r=1e3/n;for(let i=0;i<n;i++){let a=i*r;t+=\`Q\${a+r/2} 50 \${a+r} 6\`;for(let o=1;o<=5;o++){let s=(o-.5)/5;e.push({x:(a+s*r)/10,y:6+88*s*(1-s)})}}return{p:t,b:e}},[]),t=[\`#ff3b3b\`,\`#2ee66b\`,\`#ffcc33\`,\`#3bb3ff\`,\`#b45cff\`,\`#ffffff\`];return(0,z.jsxs)(\`div\`,{className:\`xmas-lights\`,children:[(0,z.jsx)(\`svg\`,{viewBox:\`0 0 1000 60\`,preserveAspectRatio:\`none\`,children:(0,z.jsx)(\`path\`,{d:e.p})}),...e.b.map((e,n)=>(0,z.jsx)(\`div\`,{className:\`xmas-bulb\`,style:{left:\`\${e.x}%\`,top:\`\${e.y/60*100}%\`,"--b":t[n%t.length],animationDelay:\`\${-(n*.53%3).toFixed(2)}s, \${-((30-n)*.09).toFixed(2)}s\`}},n))]})}`;

replaceBetween('var jh=30,Mh=', ',Nh=()=>(0,z.jsx)(Mh,', `var jh=30,${icons},${header},${weight},${xmas},${cart},${panel}`);

// shop prices read "30$" like the reference
replaceOnce('children:[ru.$||`$`,e.price.toLocaleString(`en-us`)]', 'children:[e.price.toLocaleString(`en-us`),ru.$||`$`]');

if (CHRISTMAS) {
  replaceOnce(
    'className:`inventory-wrapper`,children:[(0,z.jsx)(Ph,{})',
    'className:`inventory-wrapper inv-xmas`,children:[(0,z.jsx)(__invXmas,{}),(0,z.jsx)(Ph,{})'
  );
}

// ---------- slot: big outlined number behind quickslot items ----------
replaceOnce('n===`player`&&e.slot<=5&&(0,z.jsx)(`div`,{className:`inventory-slot-number`,children:e.slot}),', '');
replaceOnce(
  'children:Tl(e)&&(0,z.jsxs)(`div`,{className:`item-slot-wrapper`,onMouseEnter',
  'children:[n===`player`&&e.slot<=5&&(0,z.jsx)(`div`,{className:`inv-slot-watermark`,children:e.slot}),Tl(e)&&(0,z.jsxs)(`div`,{className:`item-slot-wrapper`,onMouseEnter'
);
replaceOnce(']})]})})}));function Ah', ']})]})]})}));function Ah');

// ---------- middle column: logo, Use / Give / Drop ----------
replaceOnce(
  '[,l]=yr(()=>({accept:`SLOT`,drop:e=>{e.inventory===`player`&&nu(e.item)}})),',
  '[,l]=yr(()=>({accept:`SLOT`,drop:e=>{e.inventory===`player`&&nu(e.item)}})),[,__invDrop]=yr(()=>({accept:`SLOT`,drop:e=>{if(e.inventory!==`player`)return;let t=Zl.getState().inventory.rightInventory.type;(t===`drop`||t===`newdrop`)&&wh({item:e.item,inventory:`player`})}})),'
);
replaceOnce(
  '(0,z.jsx)(`input`,{className:`inventory-control-input`',
  '(0,z.jsx)(`img`,{className:`inv-logo`,src:`../images/inventory_logo.png`,alt:``,onError:e=>{e.currentTarget.style.display=`none`}}),(0,z.jsx)(`input`,{className:`inventory-control-input`'
);
replaceOnce(
  '(0,z.jsx)(`button`,{className:`inventory-control-button`,ref:e=>{c(e)},children:ru.ui_use||`Use`})',
  '(0,z.jsxs)(`button`,{className:`inventory-control-button`,ref:e=>{c(e)},children:[__invIco(`hand`),ru.ui_use||`Use`]})'
);
replaceOnce(
  '(0,z.jsx)(`button`,{className:`inventory-control-button`,ref:e=>{l(e)},children:ru.ui_give||`Give`})',
  '(0,z.jsxs)(`button`,{className:`inventory-control-button`,ref:e=>{l(e)},children:[__invIco(`give`),ru.ui_give||`Give`]})'
);
replaceOnce(
  '(0,z.jsx)(`button`,{className:`inventory-control-button`,onClick:()=>Sl(`exit`),children:ru.ui_close||`Close`})',
  '(0,z.jsxs)(`button`,{className:`inventory-control-button`,ref:e=>{__invDrop(e)},children:[__invIco(`drop`),ru.ui_drop||`Drop`]})'
);

// ---------- item notifications: tag Added / Removed so they can be coloured differently ----------
replaceOnce('n({item:e,text:r?', 'n({item:e,kind:t,text:r?');
replaceOnce(
  '(0,z.jsx)(`div`,{className:`item-notification-action-box`,children:(0,z.jsx)(`p`,{children:e.item.text})})',
  '(0,z.jsx)(`div`,{className:`item-notification-action-box ${e.item.kind||``}`,children:(0,z.jsx)(`p`,{children:e.item.text})})'
);

// ---------- bottom bar: control hints + settings button ----------
const hint = (key, icon, label) =>
  `(0,z.jsxs)(\`div\`,{className:\`inv-hint\`,children:[${key ? `(0,z.jsx)(\`b\`,{children:\`${key}\`}),` : ''}__invIco(\`${icon}\`),(0,z.jsx)(\`span\`,{children:\`${label}\`})]})`;
replaceOnce(
  '(0,z.jsx)(`button`,{className:`useful-controls-button`,onClick:()=>r(!0),children:',
  `(0,z.jsxs)(\`div\`,{className:\`inv-hints\`,children:[${hint('CTRL +', 'mouse', 'Quick move')},${hint('', 'mouse', 'Drag item')},${hint('', 'mouseR', 'Item options')}]}),(0,z.jsxs)(\`button\`,{className:\`useful-controls-button\`,onClick:()=>r(!0),children:[__invIco(\`gear\`),\`Open Settings\`,`
);
// close the new children array; the original info-circle svg stays last and is hidden in theme.css
replaceOnce('0-64z`})})})]})},Vm=', '0-64z`})})]})]})},Vm=');

fs.writeFileSync(path.join(out, 'assets', 'index.js'), js);

// ---------- CSS + font ----------
const css = fs.readFileSync(path.join(orig, 'index.css'), 'utf8') + '\n' + fs.readFileSync(path.join(__dirname, 'theme.css'), 'utf8');
fs.writeFileSync(path.join(out, 'assets', 'index.css'), css);

let html = fs.readFileSync(path.join(orig, 'index.html'), 'utf8');
html = html.replace('family=Roboto:wght@300;400;500;700', 'family=Inter:wght@400;500;600;700;800&family=Roboto:wght@300;400;500;700');
html = html.replace(
  '<div id="root"></div>',
  '<svg width="0" height="0" style="position:absolute" aria-hidden="true"><filter id="inv-outline" color-interpolation-filters="sRGB">' +
    '<feMorphology in="SourceAlpha" operator="dilate" radius="1.2" result="grown"/>' +
    '<feComposite in="grown" in2="SourceAlpha" operator="out" result="edge"/>' +
    '<feFlood flood-color="#e1e1eb" flood-opacity=".45"/>' +
    '<feComposite in2="edge" operator="in"/>' +
    '</filter></svg>\n    <div id="root"></div>'
);
html = html.replace('</body>', fs.readFileSync(path.join(__dirname, 'preview-bar.html'), 'utf8') + '  </body>');
fs.writeFileSync(path.join(out, 'index.html'), html);

console.log('Reskin applied.');
