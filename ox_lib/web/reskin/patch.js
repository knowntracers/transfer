// Purple / clear reskin for the compiled ox_lib UI (matches the ox_inventory reskin).
// Usage (from the ox_lib folder):  node web/reskin/patch.js
// Always patches from web/build_original, so it is safe to run repeatedly.
const fs = require('fs');
const path = require('path');

const root = path.join(__dirname, '..');
const orig = path.join(root, 'build_original');
const out = path.join(root, 'build');
const JS = 'index-CkrxlNd2.js';
const CSS = 'index-SonfJNby.css';

let js = fs.readFileSync(path.join(orig, JS), 'utf8');

function replaceOnce(find, replacement) {
  const first = js.indexOf(find);
  if (first === -1) throw new Error('Anchor not found: ' + find.slice(0, 80));
  if (js.indexOf(find, first + 1) !== -1) throw new Error('Anchor not unique: ' + find.slice(0, 80));
  js = js.slice(0, first) + replacement + js.slice(first + find.length);
}

// ---------- theme: purple accent + see-through dark surfaces ----------
// Mantine reads every panel / hover / border colour from the dark palette, so making its
// surface shades translucent turns menus, dialogs, text UI and progress bars "clear".
const palette = {
  inv: ['#f5ecff', '#e6d2ff', '#d0abff', '#b982ff', '#a961ff', '#9d3cff', '#8f2cf5', '#7d1fe0', '#6a17c2', '#5711a0'],
  // 0-3 text, 4 borders / disabled, 5 hover, 6 panels, 7-9 dialogs and inputs. Neutral tones, see-through but readable.
  dark: [
    '#F2F1F5', '#D4D2DB', '#A8A5B3', '#76737F',
    'rgba(255,255,255,0.09)', 'rgba(40,36,50,0.78)',
    'rgba(16,14,22,0.66)', 'rgba(13,11,18,0.74)', 'rgba(10,9,14,0.8)', 'rgba(8,7,11,0.85)',
  ],
};
replaceOnce(
  'Fz1={colorScheme:"dark",fontFamily:"Roboto",',
  `Fz1={colorScheme:"dark",fontFamily:"Roboto",colors:${JSON.stringify(palette)},`
);
// Default to the purple palette; a server that sets its own ox:primaryColor convar still wins.
replaceOnce('v.useState({primaryColor:"blue",primaryShade:6})', 'v.useState({primaryColor:"inv",primaryShade:5})');
replaceOnce(
  'h2("getConfig").then(n=>c(n))',
  'h2("getConfig").then(n=>c(n&&n.primaryColor&&n.primaryColor!=="blue"?n:{...n,primaryColor:"inv",primaryShade:5}))'
);

// ---------- notifications: tag them, drop the icon ring, add a countdown bar ----------
replaceOnce(
  'className:`${e.container}`,children:A.jsxs(n4,{noWrap:!0,spacing:12,children:[n.icon&&A.jsx(A.Fragment,{children:n.showDuration?',
  'className:`${e.container} lib-notify lib-notify-${n.type||"inform"}`,style:{"--dur":`${l}ms`},children:[A.jsxs(n4,{noWrap:!0,spacing:12,children:[n.icon&&A.jsx(A.Fragment,{children:!1?'
);
replaceOnce(
  'children:n.description})]})]})}),{id:r,duration:l,position:o})',
  'children:n.description})]})]}),n.showDuration&&A.jsx(__libBar,{})]}),{id:r,duration:l,position:o})'
);
// The countdown is one line that runs down the left edge and along the bottom. It is drawn in real pixels
// (measured from the notification) so pathLength=100 splits the time evenly along its full length.
replaceOnce(
  'ro1=()=>{const{classes:e}=eo1()',
  '__libBar=()=>{const e=v.useRef(null),[t,c]=v.useState(null);v.useLayoutEffect(()=>{const n=e.current&&e.current.parentElement;n&&c({w:n.clientWidth,h:n.clientHeight})},[]);const d=t&&`M1.5 0V${t.h-7}Q1.5 ${t.h-1.5} 7 ${t.h-1.5}H${t.w}`;return A.jsx("svg",{ref:e,className:"lib-notify-bar",width:t?t.w:0,height:t?t.h:0,children:t&&A.jsxs(A.Fragment,{children:[A.jsx("path",{className:"lib-notify-track",d}),A.jsx("path",{className:"lib-notify-run",d,pathLength:100})]})})},ro1=()=>{const{classes:e}=eo1()'
);
// every notification type uses the purple accent (was red / teal / yellow / blue)
replaceOnce(
  'case"error":a="red.6";break;case"success":a="teal.6";break;case"warning":a="yellow.6";break;',
  'case"error":a="inv.4";break;case"success":a="inv.4";break;case"warning":a="inv.4";break;'
);

// ---------- progress bar: label + live percentage over a thin glowing bar ----------
{
  const start = js.indexOf('return S2("progressCancel",()=>c(!1)),S2("progress",');
  const end = js.indexOf(',bu1={tokenize:ku1', start);
  if (start === -1 || end === -1) throw new Error('Progress bar anchors not found');
  js = js.slice(0, start) +
    'return S2("progressCancel",()=>c(!1)),S2("progress",o=>{c(!0),r(o.label),a(o.duration)}),A.jsx(A.Fragment,{children:A.jsx(v1,{className:e.wrapper,children:A.jsx(Ot,{visible:t,onExitComplete:()=>h2("progressComplete"),children:A.jsxs("div",{className:"lib-prog",children:[A.jsxs("div",{className:"lib-prog-top",children:[A.jsx("span",{className:"lib-prog-label",children:n}),A.jsx(__libPct,{d:l})]}),A.jsx("div",{className:"lib-prog-track",children:A.jsx("div",{className:"lib-prog-fill",onAnimationEnd:s=>{s.target===s.currentTarget&&c(!1)},style:{animationDuration:`${l}ms`}})})]})})})})}' +
    js.slice(end);
}
// live percentage, written straight to the DOM each frame so the bar never re-renders
replaceOnce(
  'Mu1=()=>{const{classes:e}=Cu1()',
  '__libPct=({d:e})=>{const t=x.useRef(null);x.useEffect(()=>{const c=performance.now();let n;const r=l=>{const a=Math.min(100,Math.floor((l-c)/e*100));t.current&&(t.current.textContent=a+"%");a<100&&(n=requestAnimationFrame(r))};n=requestAnimationFrame(r);return()=>cancelAnimationFrame(n)},[e]);return A.jsx("span",{ref:t,className:"lib-prog-pct",children:"0%"})},Mu1=()=>{const{classes:e}=Cu1()'
);

// ---------- alert dialog: tagged for styling, icons on the buttons ----------
replaceOnce('A.jsx(cl,{opened:n,centered:l.centered,', 'A.jsx(cl,{className:"lib-alert",opened:n,centered:l.centered,');
replaceOnce(
  'l.cancel&&A.jsx(J2,{uppercase:!0,variant:"default",onClick:()=>o("cancel"),mr:3,',
  'l.cancel&&A.jsx(J2,{uppercase:!0,variant:"default",onClick:()=>o("cancel"),mr:3,className:"lib-btn lib-btn-cancel",leftIcon:A.jsx(g2,{icon:"xmark"}),'
);
replaceOnce(
  'A.jsx(J2,{uppercase:!0,variant:l.cancel?"light":"default",color:l.cancel?c.primaryColor:void 0,onClick:()=>o("confirm"),',
  'A.jsx(J2,{uppercase:!0,variant:l.cancel?"light":"default",color:l.cancel?c.primaryColor:void 0,onClick:()=>o("confirm"),className:"lib-btn lib-btn-confirm",leftIcon:A.jsx(g2,{icon:"check"}),'
);
// English fallback until the server's locale arrives, so buttons are never blank
replaceOnce(
  'v.useState({language:"",ui:{cancel:"",close:"",confirm:"",more:""}})',
  'v.useState({language:"en",ui:{cancel:"Cancel",close:"Close",confirm:"Confirm",more:"More..."}})'
);

// info notifications use the purple accent instead of blue
replaceOnce('default:a="blue.6";break}d3.custom', 'default:a="inv.4";break}d3.custom');

fs.writeFileSync(path.join(out, 'assets', JS), js);

// ---------- CSS ----------
const css = fs.readFileSync(path.join(orig, CSS), 'utf8') + '\n' + fs.readFileSync(path.join(__dirname, 'theme.css'), 'utf8');
fs.writeFileSync(path.join(out, 'assets', CSS), css);

// ---------- HTML: font + browser-only preview controls ----------
let html = fs.readFileSync(path.join(orig, 'index.html'), 'utf8');
html = html.replace(
  '</head>',
  '  <link rel="preconnect" href="https://fonts.gstatic.com" />\n    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&display=swap" rel="stylesheet" />\n  </head>'
);
html = html.replace('</body>', fs.readFileSync(path.join(__dirname, 'preview-bar.html'), 'utf8') + '  </body>');
fs.writeFileSync(path.join(out, 'index.html'), html);

console.log('ox_lib reskin applied.');
