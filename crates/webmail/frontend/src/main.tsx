import { createRoot } from 'react-dom/client';
import { App } from './app';
import { restorePlace } from './login';
import { Guard, NotShown, ignoreHeldEnter } from './ui';
import '../../../../design/tokens.css';
import './styles/base.css';
import './styles/shell.css';
import './styles/mail.css';
import './styles/compose.css';
import './styles/views.css';
import './styles/settings.css';
import './styles/touch.css';

restorePlace();
document.addEventListener('keydown', ignoreHeldEnter, true);
/*! rMail contains libraries by others: their notices are in /third-party-notices.txt */
createRoot(document.getElementById('root')!).render(
  // The last one: whatever fails outside the others does not leave an empty page, nor the same one after a reload.
  <Guard fallback={() => (
    <main className="boot"><NotShown what="Webmail"><button className="primary" onClick={() => { window.location.hash = '#/mail/INBOX'; window.location.reload(); }}>Start again in the Inbox</button></NotShown></main>
  )}>{() => <App />}</Guard>,
);
