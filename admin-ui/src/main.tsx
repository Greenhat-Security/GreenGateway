import React from 'react';
import ReactDOM from 'react-dom/client';

import { App } from './App';
import './styles/tokens.css';
import './App.css';
import './styles/shell.css';

ReactDOM.createRoot(document.getElementById('root') as HTMLElement).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>,
);
