import { useEffect, useState, useCallback } from 'react';

import {
  NavLink,
  Routes,
  Route,
  useNavigate,
  useLocation,
  Navigate,
} from 'react-router-dom';

import {
  ShieldCheck,
  LayoutDashboard,
  Users,
  KeyRound,
  ScrollText,
  LogOut,
  LockKeyhole,
  Activity,
  RefreshCw,
  Store,
  Utensils,
  Clock3,
  CheckCircle2,
  XCircle,
} from 'lucide-react';

import {
  ResponsiveContainer,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
} from 'recharts';

import api from './services/api';


/* =========================================================
   CONFIGURATION
========================================================= */

const nav = [
  ['/', 'Overview', LayoutDashboard],
  ['/users', 'Users', Users],
  ['/vault', 'Secret vault', KeyRound],
  ['/restaurant-review', 'Restaurant review', Store],
  ['/logs', 'Logs', ScrollText],
];

const LOG_ROLES = ['Administrator', 'Security Analyst'];

const USER_MANAGEMENT_ROLES = [
  'Administrator',
  'Security Analyst',
];

// Least-privilege navigation. Viewer is restricted to the dashboard only.
const ROLE_NAVIGATION = {
  Administrator: ['/', '/users', '/vault', '/restaurant-review', '/logs'],
  'Security Analyst': ['/', '/users', '/logs'],
  Developer: ['/', '/vault'],
  Viewer: ['/'],
};


/* =========================================================
   TIMESTAMP FORMATTER
   Displays timestamps in Indian Standard Time.
========================================================= */

function formatTimestamp(timestamp) {
  if (!timestamp) {
    return '—';
  }

  let value = String(timestamp).trim();

  // Convert Python UTC timestamps without timezone information
  // into explicit UTC timestamps.
  if (
    !value.endsWith('Z') &&
    !/[+-]\d{2}:\d{2}$/.test(value)
  ) {
    value = value.replace(' ', 'T') + 'Z';
  }

  const date = new Date(value);

  if (Number.isNaN(date.getTime())) {
    return 'Invalid timestamp';
  }

  return new Intl.DateTimeFormat('en-IN', {
    timeZone: 'Asia/Kolkata',
    day: '2-digit',
    month: '2-digit',
    year: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: true,
  }).format(date);
}

/* =========================================================
   ERROR MESSAGE HELPER
========================================================= */

function getErrorMessage(error, fallback = 'Something went wrong.') {
  const detail = error?.response?.data?.detail;

  if (typeof detail === 'string') {
    return detail;
  }

  if (Array.isArray(detail)) {
    return detail
      .map((item) => item.msg || 'Invalid input')
      .join(', ');
  }

  return fallback;
}


/* =========================================================
   LOGIN PAGE
========================================================= */

function Login({ onLogin }) {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [totpCode, setTotpCode] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  async function submit(e) {
    e.preventDefault();

    setError('');
    setBusy(true);

    try {
      const payload = {
        username,
        password,
      };

      if (totpCode.trim()) {
        payload.totp_code = totpCode.trim();
      }

      const response = await api.post(
        '/api/auth/login',
        payload
      );

      // Store the session token separately in this browser tab.
      if (!response.data.token) {
        throw new Error('Backend did not return an authentication token.');
      }
      sessionStorage.setItem('secureaccess_token', response.data.token);

      onLogin(response.data.user);
    } catch (err) {
      setError(
        getErrorMessage(
          err,
          'Unable to sign in. Check your credentials and backend.'
        )
      );
    } finally {
      setBusy(false);
    }
  }

  return (
    <main className="login-wrap">
      <section className="login-card">
        <div className="brand-icon">
          <ShieldCheck size={28} />
        </div>

        <p className="eyebrow">
          IDENTITY & ACCESS MANAGEMENT
        </p>

        <h1>
          Welcome to <span>SecureAccess</span>
        </h1>

        <p className="muted">
          Sign in to your security workspace.
        </p>

        <form onSubmit={submit}>
          <label>
            Username

            <input
              required
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              autoComplete="username"
            />
          </label>

          <label>
            Password

            <input
              required
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              autoComplete="current-password"
            />
          </label>

          <label>
            MFA code (if enabled)

            <input
              value={totpCode}
              onChange={(e) => setTotpCode(e.target.value)}
              placeholder="Enter authenticator code"
              inputMode="numeric"
              autoComplete="one-time-code"
            />
          </label>

          {error && (
            <div className="error">
              {error}
            </div>
          )}

          <button
            className="primary full"
            type="submit"
            disabled={busy}
          >
            {busy ? 'Signing in...' : 'Sign in securely'}
          </button>
        </form>

        <p className="tiny">
          Initial administrator is created using the backend setup command.
        </p>
      </section>
    </main>
  );
}


/* =========================================================
   MAIN APPLICATION
========================================================= */

function App() {
  const [user, setUser] = useState(null);
  const [pageData, setPageData] = useState(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const [authChecked, setAuthChecked] = useState(false);
  const [dashboardRefreshVersion, setDashboardRefreshVersion] = useState(0);

  const navigate = useNavigate();
  const location = useLocation();

  const isAuditAuthorized = LOG_ROLES.includes(user?.role);

  const isUserManagementAuthorized =
    USER_MANAGEMENT_ROLES.includes(user?.role);


  /* -------------------------------------------------------
     RESTORE SESSION
  ------------------------------------------------------- */

  useEffect(() => {
    let active = true;

    async function restoreSession() {
      try {
        const response = await api.get('/api/auth/me');

        if (active) {
          setUser(response.data);
        }
      } catch {
        if (active) {
          setUser(null);
        }
      } finally {
        if (active) {
          setAuthChecked(true);
        }
      }
    }

    restoreSession();

    return () => {
      active = false;
    };
  }, []);


  /* -------------------------------------------------------
     LOAD CURRENT PAGE DATA
  ------------------------------------------------------- */

  const load = useCallback(async () => {
    if (!user) {
      return;
    }

    const path = location.pathname;

    /*
      Protect restricted pages in the frontend.
      Backend authorization must still enforce permissions.
    */

    if (
      path === '/logs' &&
      !LOG_ROLES.includes(user.role)
    ) {
      setPageData(null);
      setError('You do not have permission to view security logs.');
      navigate('/', { replace: true });
      return;
    }

    if (
      path === '/users' &&
      !USER_MANAGEMENT_ROLES.includes(user.role)
    ) {
      setPageData(null);
      setError('You do not have permission to view user management.');
      navigate('/', { replace: true });
      return;
    }

    const allowedPaths = ROLE_NAVIGATION[user.role] || ['/'];
    if (!allowedPaths.includes(path)) {
      setPageData(null);
      setError('You do not have permission to view this page.');
      navigate('/', { replace: true });
      return;
    }

    const endpoints = {
      '/': '/api/dashboard/stats',
      '/users': '/api/users',
      '/vault': '/api/vault',
      '/logs': '/api/security-events',
    };

    const endpoint = endpoints[path];

    if (!endpoint) {
      return;
    }

    setBusy(true);
    setError('');

    try {
      const response = await api.get(endpoint);

      setPageData(response.data);
    } catch (err) {
      setPageData(null);

      setError(
        getErrorMessage(
          err,
          'Could not load data from the backend.'
        )
      );
    } finally {
      setBusy(false);
    }
  }, [user, location.pathname, navigate]);


  useEffect(() => {
    if (user) {
      load();
    }
  }, [user, location.pathname, load]);


  // Refresh both the security metrics and Food Atlas aggregates only
  // when the user explicitly presses Refresh on the Overview page.
  const handleRefresh = useCallback(() => {
    if (location.pathname === '/') {
      setDashboardRefreshVersion((version) => version + 1);
    }
    load();
  }, [location.pathname, load]);


  /* -------------------------------------------------------
     LOGIN CALLBACK
  ------------------------------------------------------- */

  function handleLogin(loggedInUser) {
    setUser(loggedInUser);
    setPageData(null);
    setError('');

    navigate('/');
  }


  /* -------------------------------------------------------
     LOGOUT
  ------------------------------------------------------- */

  async function logout() {
    try {
      await api.post('/api/auth/logout');
    } catch (err) {
      console.error('Logout request failed:', err);
    } finally {
      // Clear only this tab's token; other tabs keep their own sessions.
      sessionStorage.removeItem('secureaccess_token');
      setUser(null);
      setPageData(null);
      setError('');

      navigate('/');
    }
  }


  /* -------------------------------------------------------
     AUTHENTICATION LOADING
  ------------------------------------------------------- */

  if (!authChecked) {
    return (
      <main className="login-wrap">
        <section className="login-card">
          <ShieldCheck size={30} />
          <h1>SecureAccess</h1>
          <p className="muted">
            Checking your session...
          </p>
        </section>
      </main>
    );
  }


  /* -------------------------------------------------------
     LOGIN SCREEN
  ------------------------------------------------------- */

  if (!user) {
    return (
      <Login onLogin={handleLogin} />
    );
  }


  /* -------------------------------------------------------
     PAGE TITLE
  ------------------------------------------------------- */

  const titles = {
    '/': 'Security overview',
    '/users': 'User management',
    '/vault': 'Secret vault',
    '/restaurant-review': 'Restaurant review',
    '/logs': 'Security Logs',
  };

  const title =
    titles[location.pathname] || 'Security overview';


  /* -------------------------------------------------------
     NAVIGATION FILTERING
  ------------------------------------------------------- */

  const allowedPaths = ROLE_NAVIGATION[user.role] || ['/'];
  const visibleNavigation = nav.filter(([path]) =>
    allowedPaths.includes(path)
  );


  /* -------------------------------------------------------
     APPLICATION LAYOUT
  ------------------------------------------------------- */

  return (
    <div className="app-shell">

      <aside className="sidebar">

        <div className="brand">

          <div className="brand-icon small">
            <ShieldCheck />
          </div>

          <div>
            <b>SecureAccess</b>
          </div>

        </div>

        <div className="nav-label">
          WORKSPACE
        </div>

        <nav>
          {visibleNavigation.map(([to, label, Icon]) => (
            <NavLink
              key={to}
              to={to}
              end={to === '/'}
              className={({ isActive }) =>
                isActive
                  ? 'nav-item active'
                  : 'nav-item'
              }
            >
              <Icon size={18} />
              {label}
            </NavLink>
          ))}
        </nav>


      </aside>

      <nav className="mobile-bottom-nav" aria-label="Primary navigation">
        {visibleNavigation.map(([to, label, Icon]) => (
          <NavLink
            key={`mobile-${to}`}
            to={to}
            end={to === '/'}
            className={({ isActive }) =>
              isActive ? 'mobile-nav-item active' : 'mobile-nav-item'
            }
          >
            <Icon size={19} />
            <span>{label === 'Restaurant review' ? 'Review' : label === 'Secret vault' ? 'Vault' : label === 'Logs' ? 'Logs' : label}</span>
          </NavLink>
        ))}
      </nav>

      <main className="main">

        <header className="topbar">

          <div>
            <div className="eyebrow">
              FOOD ATLAS SECURITY CENTRE
            </div>

            <h1>{title}</h1>
          </div>

          <div className="user-chip">

            <div className="avatar">
              {user.username?.slice(0, 1).toUpperCase()}
            </div>

            <div>
              <b>{user.username}</b>
              <small>{user.role}</small>
            </div>

            <button
              className="icon-btn"
              title="Log out"
              onClick={logout}
            >
              <LogOut size={17} />
            </button>

          </div>

        </header>


        <div className="content">

          {error && (
            <div className="error">
              {error}
            </div>
          )}


          <div className="page-tools">

            <button
              className="secondary"
              onClick={handleRefresh}
              disabled={busy}
            >
              <RefreshCw size={15} />
              Refresh
            </button>

          </div>


          <Routes>

            <Route
              path="/"
              element={
                <Dashboard
                  data={pageData}
                  user={user}
                  refreshVersion={dashboardRefreshVersion}
                />
              }
            />


            <Route
              path="/users"
              element={
                isUserManagementAuthorized
                  ? (
                    <UsersPage
                      data={pageData}
                      user={user}
                      refresh={load}
                    />
                  )
                  : <Navigate to="/" replace />
              }
            />


            <Route
              path="/vault"
              element={
                (ROLE_NAVIGATION[user.role] || ['/']).includes('/vault')
                  ? (
                    <VaultPage
                      data={pageData}
                      user={user}
                      refresh={load}
                    />
                  )
                  : <Navigate to="/" replace />
              }
            />


            <Route
              path="/restaurant-review"
              element={
                (ROLE_NAVIGATION[user.role] || ['/']).includes('/restaurant-review')
                  ? <ReviewPage />
                  : <Navigate to="/" replace />
              }
            />


            <Route
              path="/logs"
              element={
                isAuditAuthorized
                  ? <LogsPage data={pageData} />
                  : <Navigate to="/" replace />
              }
            />

            <Route
              path="/events"
              element={<Navigate to="/logs" replace />}
            />


            <Route
              path="*"
              element={
                <div className="panel">
                  Page not found.
                </div>
              }
            />

          </Routes>

        </div>

      </main>

    </div>
  );
}


/* =========================================================
   DASHBOARD
========================================================= */

function Dashboard({ data, user, refreshVersion }) {
  const [foodAtlasStats, setFoodAtlasStats] = useState(null);
  const [foodAtlasStatsError, setFoodAtlasStatsError] = useState('');
  const [foodAtlasStatsLoading, setFoodAtlasStatsLoading] = useState(false);
  const isAdministrator = user?.role === 'Administrator';

  useEffect(() => {
    let active = true;

    if (!isAdministrator) {
      setFoodAtlasStats(null);
      setFoodAtlasStatsError('');
      setFoodAtlasStatsLoading(false);
      return () => {
        active = false;
      };
    }

    async function loadFoodAtlasStats() {
      setFoodAtlasStatsLoading(true);
      setFoodAtlasStatsError('');

      try {
        const response = await api.get('/api/restaurant-review/stats', {
          params: refreshVersion > 0 ? { force_refresh: true } : undefined,
        });
        if (active) setFoodAtlasStats(response.data);
      } catch (err) {
        if (active) {
          setFoodAtlasStats(null);
          setFoodAtlasStatsError(
            getErrorMessage(err, 'Food Atlas metrics are currently unavailable.')
          );
        }
      } finally {
        if (active) setFoodAtlasStatsLoading(false);
      }
    }

    loadFoodAtlasStats();
    return () => { active = false; };
  }, [isAdministrator, refreshVersion]);

  if (!data) {
    return <div className="panel">Loading dashboard data...</div>;
  }

  const securityCards = [
    ['Total users', data.users_total, 'Registered identities', Activity],
    ['Active accounts', data.users_active, 'Enabled accounts', Activity],
    ['Failed logins', data.failed_logins, 'Authentication failures', Activity],
    ['Access denied', data.access_denied, 'Denied security events', Activity],
  ];

  const foodAtlasCards = [
    ['Total restaurants', foodAtlasStats?.total_restaurants, 'Published restaurants', Utensils],
    ['Pending requests', foodAtlasStats?.pending_requests, 'Awaiting review', Clock3],
    ['Accepted requests', foodAtlasStats?.accepted_requests, 'Approved submissions', CheckCircle2],
    ['Denied requests', foodAtlasStats?.denied_requests, 'Rejected submissions', XCircle],
  ];

  function renderCards(cards, group) {
    return cards.map(([label, value, sub, Icon]) => (
      <div className="stat-card" key={label} data-metric-group={group}>
        <div className="stat-top">
          <span>{label}</span>
          <Icon size={17} />
        </div>
        <strong>
          {group === 'food-atlas' && !isAdministrator
            ? '—'
            : group === 'food-atlas' && foodAtlasStatsLoading
              ? '…'
              : value ?? (group === 'food-atlas' ? '—' : 0)}
        </strong>
        <small>
          {group === 'food-atlas' && !isAdministrator
            ? 'Administrator access required'
            : group === 'food-atlas' && foodAtlasStatsLoading
              ? 'Fetching Food Atlas data'
              : group === 'food-atlas' && foodAtlasStatsError
                ? 'Temporarily unavailable'
                : sub}
        </small>
      </div>
    ));
  }

  return (
    <>
      <div className="stats-grid">
        {renderCards(securityCards, 'security')}
      </div>

      <div className="stats-grid food-atlas-stats-grid">
        {renderCards(foodAtlasCards, 'food-atlas')}
      </div>

      {foodAtlasStatsError && isAdministrator && (
        <div className="error food-atlas-stats-error" role="status">
          Food Atlas metrics could not be loaded: {foodAtlasStatsError}
        </div>
      )}

      <div className="two-col">
        <section className="panel">
          <div className="panel-head">
            <div>
              <h2>Authentication activity</h2>
              <p>Recorded login outcomes</p>
            </div>
            <Activity />
          </div>
          <div className="chart">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart
                data={[
                  { name: 'Successful', count: data.successful_logins || 0 },
                  { name: 'Failed', count: data.failed_logins || 0 },
                ]}
              >
                <XAxis dataKey="name" stroke="#8792a5" />
                <YAxis stroke="#8792a5" />
                <Tooltip contentStyle={{ background: '#151a24', border: '1px solid #2b3444' }} />
                <Bar dataKey="count" fill="#5b8cff" radius={[5, 5, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </section>

        <section className="panel">
          <div className="panel-head">
            <div>
              <h2>System posture</h2>
              <p>Current database totals</p>
            </div>
            <LockKeyhole />
          </div>
          <div className="posture-row">
            <span>Disabled accounts</span>
            <b>{data.users_disabled ?? 0}</b>
          </div>
          <div className="posture-row">
            <span>Encrypted vault entries</span>
            <b>{data.vault_entries ?? 0}</b>
          </div>
          <div className="safe-badge">
            <ShieldCheck size={17} />
            Backend-enforced access controls
          </div>
        </section>
      </div>
    </>
  );
}


function UsersPage({ data, user, refresh }) {
  const isAdmin = user.role === 'Administrator';
  const [actionMessage, setActionMessage] = useState('');
  const [busyUserId, setBusyUserId] = useState('');
  const [generatedMfa, setGeneratedMfa] = useState({});

  async function updateUser(item, changes, successMessage) {
    setActionMessage('');
    setBusyUserId(item.id);

    try {
      await api.patch(`/api/users/${item.id}`, changes);
      setActionMessage(successMessage);
      await refresh();
    } catch (err) {
      setActionMessage(getErrorMessage(err, 'Could not update this user.'));
    } finally {
      setBusyUserId('');
    }
  }

  return (
    <section className="panel">
      <div className="panel-head">
        <div>
          <h2>Directory</h2>
          <p>User identities and assigned roles</p>
        </div>
        <Users />
      </div>

      {isAdmin ? (
        <CreateUser refresh={refresh} />
      ) : (
        <p className="muted">
          Read-only view. Administrator privileges are required to create or change users.
        </p>
      )}

      {actionMessage && <div className="tiny" style={{ marginBottom: 12 }}>{actionMessage}</div>}

      <div className="table-scroll">
        <table>
          <thead>
            <tr>
              <th>Username</th>
              <th>Email</th>
              <th>Role</th>
              <th>Status</th>
              <th>MFA</th>
              {isAdmin && <th>Administrator controls</th>}
            </tr>
          </thead>
          <tbody>
            {(Array.isArray(data) ? data : []).map((item) => (
              <tr key={item.id}>
                <td data-label="Username">{item.username}</td>
                <td data-label="Email">{item.email}</td>
                <td data-label="Role">
                  {isAdmin ? (
                    <select
                      aria-label={`Role for ${item.username}`}
                      value={item.role}
                      disabled={busyUserId === item.id}
                      onChange={(e) => updateUser(
                        item,
                        { role: e.target.value },
                        `Role updated for ${item.username}.`
                      )}
                    >
                      {['Administrator', 'Security Analyst', 'Developer', 'Viewer'].map((role) => (
                        <option key={role} value={role}>{role}</option>
                      ))}
                    </select>
                  ) : (
                    <span className="pill">{item.role}</span>
                  )}
                </td>
                <td data-label="Status">
                  <span className={item.status === 'Active' ? 'success-text' : 'danger-text'}>
                    {item.status}
                  </span>
                </td>
                <td data-label="MFA">{item.mfa_enabled ? 'Enabled' : 'Disabled'}</td>
                {isAdmin && (
                  <td data-label="Administrator controls">
                    <div className="user-admin-controls" style={{ display: 'flex', flexWrap: 'wrap', gap: 7 }}>
                      <button
                        className="secondary"
                        disabled={busyUserId === item.id}
                        onClick={() => updateUser(
                          item,
                          { status: item.status === 'Active' ? 'Disabled' : 'Active' },
                          `${item.username} account ${item.status === 'Active' ? 'disabled' : 'activated'}.`
                        )}
                      >
                        {item.status === 'Active' ? 'Disable account' : 'Activate account'}
                      </button>
                      <button
                        className="secondary"
                        disabled={busyUserId === item.id}
                        onClick={async () => {
                          setActionMessage('');
                          setBusyUserId(item.id);
                          try {
                            const response = await api.post(
                              `/api/users/${item.id}/mfa-code`
                            );
                            setGeneratedMfa((previous) => ({
                              ...previous,
                              [item.id]: response.data,
                            }));
                            setActionMessage(
                              `A new MFA code was generated for ${item.username}. Give it to the user now.`
                            );
                            await refresh();
                          } catch (err) {
                            setActionMessage(
                              getErrorMessage(err, 'Could not generate an MFA code.')
                            );
                          } finally {
                            setBusyUserId('');
                          }
                        }}
                      >
                        Generate MFA code
                      </button>
                      {generatedMfa[item.id] && (
                        <div style={{ marginTop: 8, padding: 9, border: '1px solid #303b4d', borderRadius: 7 }}>
                          <small className="tiny" style={{ display: 'block' }}>
                            Give this code to {item.username} now. It is shown only once.
                          </small>
                          <strong style={{ display: 'block', fontSize: 22, letterSpacing: 3, margin: '5px 0' }}>
                            {generatedMfa[item.id].code}
                          </strong>
                          <small className="tiny">
                            Expires: {formatTimestamp(generatedMfa[item.id].expires_at)}
                          </small>
                          <button
                            type="button"
                            className="secondary"
                            style={{ display: 'block', marginTop: 7 }}
                            onClick={() => setGeneratedMfa((previous) => {
                              const next = { ...previous };
                              delete next[item.id];
                              return next;
                            })}
                          >
                            Hide code
                          </button>
                        </div>
                      )}
                    </div>
                  </td>
                )}
              </tr>
            ))}
          </tbody>
        </table>
        {Array.isArray(data) && data.length === 0 && (
          <div className="empty">No users found.</div>
        )}
      </div>
    </section>
  );
}

/* =========================================================
   CREATE USER
========================================================= */

function CreateUser({ refresh }) {
  const [username, setUsername] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [role, setRole] = useState('Viewer');
  const [msg, setMsg] = useState('');
  const [busy, setBusy] = useState(false);

  async function submit(e) {
    e.preventDefault();

    setMsg('');

    if (password.length < 6) {
      setMsg('Password must contain at least 6 characters.');
      return;
    }

    setBusy(true);

    try {
      await api.post('/api/users', {
        username,
        email,
        password,
        role,
      });

      setMsg('User created successfully.');

      setUsername('');
      setEmail('');
      setPassword('');
      setRole('Viewer');

      await refresh();

    } catch (err) {
      setMsg(
        getErrorMessage(err, 'User creation failed.')
      );
    } finally {
      setBusy(false);
    }
  }

  return (
    <form
      className="inline-form"
      onSubmit={submit}
    >

      <input
        placeholder="Username"
        required
        minLength={3}
        value={username}
        onChange={(e) => setUsername(e.target.value)}
      />

      <input
        placeholder="Email"
        type="email"
        required
        value={email}
        onChange={(e) => setEmail(e.target.value)}
      />

      <input
        placeholder="Password (minimum 6 characters)"
        type="password"
        required
        minLength={6}
        value={password}
        onChange={(e) => setPassword(e.target.value)}
      />

      <select
        value={role}
        onChange={(e) => setRole(e.target.value)}
      >
        {[
          'Administrator',
          'Security Analyst',
          'Developer',
          'Viewer',
        ].map((item) => (
          <option key={item} value={item}>
            {item}
          </option>
        ))}
      </select>

      <button
        className="primary"
        disabled={busy}
      >
        {busy ? 'Creating...' : 'Create user'}
      </button>

      {msg && (
        <span className="tiny">
          {msg}
        </span>
      )}

    </form>
  );
}


/* =========================================================
   SECRET VAULT
========================================================= */

function VaultPage({ data, user, refresh }) {
  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const [secret, setSecret] = useState('');
  const [msg, setMsg] = useState('');
  const [revealed, setRevealed] = useState({});
  const [busy, setBusy] = useState(false);

  const canManageVault = [
    'Administrator',
    'Developer',
  ].includes(user.role);


  async function create(e) {
    e.preventDefault();

    setMsg('');
    setBusy(true);

    try {
      await api.post('/api/vault', {
        name,
        description,
        secret,
      });

      setMsg('Secret encrypted and stored.');

      setName('');
      setDescription('');
      setSecret('');

      await refresh();

    } catch (err) {
      setMsg(
        getErrorMessage(err, 'Could not store secret.')
      );
    } finally {
      setBusy(false);
    }
  }


  async function reveal(id) {
    setMsg('');

    try {
      const response = await api.post(
        `/api/vault/${id}/reveal`
      );

      setRevealed((previous) => ({
        ...previous,
        [id]: response.data.secret,
      }));

    } catch (err) {
      setMsg(
        getErrorMessage(err, 'Secret retrieval denied.')
      );
    }
  }


  return (
    <section className="panel">

      <div className="panel-head">
        <div>
          <h2>Encrypted secret vault</h2>

          <p>
            Values are encrypted before database persistence.
            List responses never include secret contents.
          </p>
        </div>

        <KeyRound />
      </div>


      {canManageVault && (
        <form
          className="form-grid"
          onSubmit={create}
        >

          <label>
            Entry name

            <input
              required
              value={name}
              onChange={(e) => setName(e.target.value)}
            />
          </label>

          <label>
            Description

            <input
              value={description}
              onChange={(e) => setDescription(e.target.value)}
            />
          </label>

          <label className="span-2">
            Sample secret

            <input
              required
              type="password"
              value={secret}
              onChange={(e) => setSecret(e.target.value)}
              placeholder="Never use a real credential"
            />
          </label>

          <button
            className="primary"
            disabled={busy}
          >
            {busy ? 'Saving...' : 'Encrypt and save'}
          </button>

          {msg && (
            <span className="tiny">
              {msg}
            </span>
          )}

        </form>
      )}


      {!canManageVault && (
        <p className="muted">
          You have read-only access to this vault view.
        </p>
      )}


      {msg && !canManageVault && (
        <div className="error">
          {msg}
        </div>
      )}


      <div className="vault-list">

        {(Array.isArray(data) ? data : []).map((item) => (
          <div
            className="vault-item"
            key={item.id}
          >

            <div className="vault-icon">
              <KeyRound />
            </div>

            <div className="vault-meta">

              <b>{item.name}</b>

              <small>
                {item.description || 'No description'}
                {' · '}
                ••••••••
              </small>

              {revealed[item.id] && (
                <code>
                  {revealed[item.id]}
                </code>
              )}

            </div>

            {canManageVault && (
              <button
                className="secondary"
                onClick={() => reveal(item.id)}
              >
                {revealed[item.id]
                  ? 'Reveal again'
                  : 'Reveal secret'}
              </button>
            )}

          </div>
        ))}


        {Array.isArray(data) && data.length === 0 && (
          <p className="muted">
            No vault entries yet.
          </p>
        )}

      </div>

    </section>
  );
}




/* =========================================================
   SECURITY LOGS PAGE
========================================================= */

function LogsPage({ data }) {
  return (
    <section className="panel">

      <div className="panel-head">
        <div>
          <h2>Security log</h2>

          <p>
            Read-only security logs, newest first.
          </p>
        </div>

        <ScrollText />
      </div>


      <LogsTable
        items={data?.items || []}
      />

    </section>
  );
}


/* =========================================================
   SECURITY LOGS TABLE
========================================================= */

function LogsTable({ items }) {
  const events = Array.isArray(items) ? items : [];

  function resultClass(result) {
    return result === 'SUCCESS'
      ? 'success-text'
      : ['DENIED', 'FAILURE'].includes(result)
        ? 'danger-text'
        : 'pill';
  }

  return (
    <div className="events-view">
      <div className="events-mobile-list">
        {events.map((event) => (
          <article className="event-mobile-card" key={`mobile-${event.id}`}>
            <div className="event-mobile-top">
              <strong>{event.actor_username || 'Unknown'}</strong>
              <span className={resultClass(event.result)}>{event.result || '—'}</span>
            </div>
            <div className="event-mobile-details">
              <div>
                <span>Event</span>
                <strong>{event.event_type || '—'}</strong>
              </div>
              <div>
                <span>Action</span>
                <strong>{event.action || '—'}</strong>
              </div>
              <div>
                <span>Resource</span>
                <strong>{event.resource || '—'}</strong>
              </div>
              <div className="event-mobile-time">
                <span>Timestamp (IST)</span>
                <strong>{formatTimestamp(event.created_at)}</strong>
              </div>
            </div>
            {event.actor_id && (
              <div className="event-mobile-id">
                <span>Actor ID</span>
                <code>{event.actor_id}</code>
              </div>
            )}
          </article>
        ))}
        {events.length === 0 && (
          <div className="empty">No events recorded yet.</div>
        )}
      </div>

      <div className="table-scroll events-desktop-table">
        <table>
          <thead>
            <tr>
              <th>Actor</th>
              <th>Event</th>
              <th>Action</th>
              <th>Result</th>
              <th>Resource</th>
              <th>Timestamp (IST)</th>
            </tr>
          </thead>
          <tbody>
            {events.map((event) => (
              <tr key={event.id}>
                <td>
                  <strong>{event.actor_username || 'Unknown'}</strong>
                  {event.actor_id && (
                    <small className="event-actor-id">ID: {event.actor_id}</small>
                  )}
                </td>
                <td>{event.event_type || '—'}</td>
                <td>{event.action || '—'}</td>
                <td>
                  <span className={resultClass(event.result)}>
                    {event.result || '—'}
                  </span>
                </td>
                <td>{event.resource || '—'}</td>
                <td>{formatTimestamp(event.created_at)}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {events.length === 0 && (
          <div className="empty">No events recorded yet.</div>
        )}
      </div>
    </div>
  );
}

/* =========================================================
   RESTAURANT REVIEW (administrators only)
   Submissions live in Food Atlas. This page asks the SecureAccess
   backend, which relays to Food Atlas. All permission checks happen
   on the server; hiding this page is only a convenience.
========================================================= */

const REVIEW_STATUSES = [
  ['pending', 'Waiting for review'],
  ['approved', 'Approved'],
  ['rejected', 'Rejected'],
  ['withdrawn', 'Withdrawn by submitter'],
  ['all', 'Everything'],
];

function hostOf(url) {
  try {
    return new URL(url).hostname;
  } catch {
    return null;
  }
}

function ReviewPage() {
  const [status, setStatus] = useState('pending');
  const [items, setItems] = useState([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [message, setMessage] = useState('');
  const [working, setWorking] = useState(null);
  const [rejectingId, setRejectingId] = useState(null);
  const [reason, setReason] = useState('');

  const loadItems = useCallback(async () => {
    setLoading(true);
    setError('');

    try {
      const response = await api.get('/api/restaurant-review/submissions', {
        params: { status },
      });
      setItems(response.data.items || []);
      setTotal(response.data.total || 0);
    } catch (err) {
      setItems([]);
      setTotal(0);
      setError(getErrorMessage(err, 'Could not load submissions from Food Atlas.'));
    } finally {
      setLoading(false);
    }
  }, [status]);

  useEffect(() => {
    loadItems();
  }, [loadItems]);

  async function approve(item) {
    const name = item.data?.name || 'this place';

    if (!window.confirm(`Approve "${name}"? It will become visible to everyone on Food Atlas.`)) {
      return;
    }

    setWorking(item.id);
    setError('');
    setMessage('');

    try {
      const response = await api.post(`/api/restaurant-review/submissions/${item.id}/approve`);
      setMessage(
        response.data.changed
          ? `"${name}" was approved and published.`
          : `"${name}" was already approved. Publishing has been checked.`
      );
      await loadItems();
    } catch (err) {
      setError(getErrorMessage(err, 'Could not approve this submission.'));
      await loadItems();
    } finally {
      setWorking(null);
    }
  }

  async function reject(item) {
    const name = item.data?.name || 'this place';
    setWorking(item.id);
    setError('');
    setMessage('');

    try {
      await api.post(`/api/restaurant-review/submissions/${item.id}/reject`, {
        reason: reason.trim(),
      });
      setMessage(`"${name}" was rejected. It stays unpublished.`);
      setRejectingId(null);
      setReason('');
      await loadItems();
    } catch (err) {
      setError(getErrorMessage(err, 'Could not reject this submission.'));
    } finally {
      setWorking(null);
    }
  }

  return (
    <section className="panel">

      <div className="panel-head">
        <div>
          <h2>Restaurant review</h2>
          <p>
            Places submitted on Food Atlas. Nothing is public until you approve it.
            Every decision is recorded with your name.
          </p>
        </div>

        <Store />
      </div>

      <div className="inline-form">
        <select
          value={status}
          onChange={(e) => {
            setStatus(e.target.value);
            setRejectingId(null);
            setMessage('');
          }}
          aria-label="Filter by status"
        >
          {REVIEW_STATUSES.map(([value, label]) => (
            <option key={value} value={value}>{label}</option>
          ))}
        </select>

        <button
          className="secondary"
          type="button"
          onClick={loadItems}
          disabled={loading}
        >
          <RefreshCw size={15} />
          {loading ? 'Loading...' : 'Refresh'}
        </button>
      </div>

      {error && <div className="error">{error}</div>}
      {message && <div className="decision decision-good">{message}</div>}

      <p className="muted">
        {loading ? 'Loading...' : `${total} submission${total === 1 ? '' : 's'}`}
      </p>

      <div className="review-list">
        {items.map((item) => {
          const d = item.data || {};
          const s = item.submitter || {};
          const imageHost = d.image ? hostOf(d.image) : null;
          const isPending = item.status === 'pending';
          const needsRepair = item.status === 'approved' && item.published === false;
          const busyHere = working === item.id;

          return (
            <article className="review-card" key={item.id}>

              <div className="review-head">
                <div>
                  <h3>{d.name}</h3>
                  <small className="tiny">
                    {[d.cuisine, d.category, d.price_range].filter(Boolean).join(' · ')}
                  </small>
                </div>

                <span
                  className={
                    item.status === 'approved'
                      ? 'success-text'
                      : item.status === 'rejected'
                        ? 'danger-text'
                        : 'pill'
                  }
                >
                  {item.status}
                </span>
              </div>

              {d.description && <p className="review-desc">{d.description}</p>}

              <dl className="review-grid">
                <div><dt>Address</dt><dd>{d.address || '—'}</dd></div>
                <div><dt>Phone</dt><dd>{d.phone || '—'}</dd></div>
                <div><dt>Hours</dt><dd>{d.hours || '—'}</dd></div>
                <div>
                  <dt>Location</dt>
                  <dd>
                    {Number(d.lat).toFixed(5)}, {Number(d.lng).toFixed(5)}{' '}
                    <a
                      href={`https://www.openstreetmap.org/?mlat=${d.lat}&mlon=${d.lng}#map=17/${d.lat}/${d.lng}`}
                      target="_blank"
                      rel="noopener noreferrer"
                    >
                      view on map
                    </a>
                  </dd>
                </div>
                <div>
                  <dt>Photo link</dt>
                  <dd>
                    {imageHost ? (
                      <a href={d.image} target="_blank" rel="noopener noreferrer nofollow">
                        {imageHost}
                      </a>
                    ) : '—'}
                    {imageHost && <small className="tiny"> (not loaded here, on purpose)</small>}
                  </dd>
                </div>
                <div>
                  <dt>Submitted by</dt>
                  <dd>
                    {s.name ? `${s.name} · ` : ''}{s.email}
                    <small className="tiny" style={{ display: 'block', overflowWrap: 'anywhere' }}>
                      ID: {s.uid}
                    </small>
                  </dd>
                </div>
                <div><dt>Submitted</dt><dd>{formatTimestamp(item.submitted_at)}</dd></div>
              </dl>

              {item.decision && (
                <div className="review-decision">
                  <b>{item.status === 'rejected' ? 'Rejected' : 'Approved'}</b>
                  {' by '}
                  <strong>{item.decision.by?.username || 'unknown'}</strong>
                  {' on '}
                  {formatTimestamp(item.decision.at)}
                  {item.decision.reason && (
                    <div>Reason shown to the submitter: {item.decision.reason}</div>
                  )}
                </div>
              )}

              {needsRepair && (
                <div className="error">
                  Approved, but the public listing was not created (a temporary error).
                  Press the button to finish publishing.
                </div>
              )}

              {(isPending || needsRepair) && rejectingId !== item.id && (
                <div className="review-actions">
                  <button
                    className="primary"
                    type="button"
                    onClick={() => approve(item)}
                    disabled={busyHere}
                  >
                    {busyHere ? 'Working...' : needsRepair ? 'Finish publishing' : 'Approve'}
                  </button>

                  {isPending && (
                    <button
                      className="secondary"
                      type="button"
                      onClick={() => {
                        setRejectingId(item.id);
                        setReason('');
                      }}
                      disabled={busyHere}
                    >
                      Reject…
                    </button>
                  )}
                </div>
              )}

              {isPending && rejectingId === item.id && (
                <div className="review-reject">
                  <label>
                    Reason (the submitter will see this, so keep it polite)
                    <textarea
                      value={reason}
                      onChange={(e) => setReason(e.target.value)}
                      maxLength={500}
                      rows={3}
                      placeholder="For example: This looks like a duplicate of an existing listing."
                    />
                  </label>

                  <div className="review-actions">
                    <button
                      className="primary danger"
                      type="button"
                      onClick={() => reject(item)}
                      disabled={busyHere || reason.trim().length < 3}
                    >
                      {busyHere ? 'Working...' : 'Confirm rejection'}
                    </button>

                    <button
                      className="secondary"
                      type="button"
                      onClick={() => setRejectingId(null)}
                      disabled={busyHere}
                    >
                      Cancel
                    </button>
                  </div>
                </div>
              )}

            </article>
          );
        })}
      </div>

      {!loading && items.length === 0 && !error && (
        <div className="empty">
          {status === 'pending'
            ? 'No places are waiting for review.'
            : 'Nothing to show for this filter.'}
        </div>
      )}

    </section>
  );
}


export default App;