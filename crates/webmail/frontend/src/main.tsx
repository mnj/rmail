import { createRoot } from 'react-dom/client';
import { App } from './app';
import { restorePlace } from './login';
import { ignoreHeldEnter } from './ui';
import './styles/tokens.css';
import './styles/base.css';
import './styles/shell.css';
import './styles/mail.css';
import './styles/compose.css';
import './styles/views.css';
import './styles/settings.css';
import './styles/touch.css';

restorePlace();
document.addEventListener('keydown', ignoreHeldEnter, true);
createRoot(document.getElementById('root')!).render(<App />);
