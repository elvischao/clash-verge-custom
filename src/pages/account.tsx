import {
  Box,
  Button,
  CircularProgress,
  Stack,
  TextField,
  Typography,
} from '@mui/material'
import { useEffect, useState } from 'react'

import { BasePage } from '@/components/base'
import { useI18n } from '@/hooks/use-i18n'
import { useProfiles } from '@/hooks/use-profiles'
import type { AuthAccount } from '@/services/bindings'
import {
  authAccount,
  authImportSubscription,
  authLogin,
  authLogout,
} from '@/services/cmds'
import { mutate } from '@/services/mutate'
import { showNotice } from '@/services/notice-service'

export default function AccountPage() {
  const { t } = useI18n()
  const { mutateProfiles, patchProfiles } = useProfiles()

  const [account, setAccount] = useState<AuthAccount | null>(null)
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [loading, setLoading] = useState(false)

  useEffect(() => {
    void authAccount().then(setAccount)
  }, [])

  const activateSubscription = async () => {
    const imported = await mutate(() => authImportSubscription(), {
      id: 'auth-import-subscription',
      errorNotice: false,
    })
    if (!imported.ok) return

    await mutateProfiles()
    await patchProfiles({ current: imported.value })
  }

  const onLogin = async () => {
    if (!email || !password || loading) return
    setLoading(true)
    try {
      const loggedIn = await mutate(() => authLogin(email, password), {
        id: 'auth-login',
        errorNotice: false,
      })
      if (!loggedIn.ok) return

      setAccount(loggedIn.value)
      setPassword('')
      await activateSubscription()
      showNotice.success('shared.account.feedback.loginSuccess')
    } catch (error) {
      showNotice.error(error)
    } finally {
      setLoading(false)
    }
  }

  const onSync = async () => {
    if (loading) return
    setLoading(true)
    try {
      await activateSubscription()
      showNotice.success('shared.account.feedback.syncSuccess')
    } catch (error) {
      showNotice.error(error)
    } finally {
      setLoading(false)
    }
  }

  const onLogout = async () => {
    if (loading) return
    setLoading(true)
    try {
      await mutate(() => authLogout(), {
        id: 'auth-logout',
        errorNotice: false,
      })
      setAccount(null)
      showNotice.success('shared.account.feedback.logoutSuccess')
    } catch (error) {
      showNotice.error(error)
    } finally {
      setLoading(false)
    }
  }

  return (
    <BasePage title={t('shared.account.title')}>
      <Box sx={{ maxWidth: 420, pt: 1 }}>
        {account ? (
          <Stack spacing={2}>
            <Typography color="text.secondary">
              {t('shared.account.loggedInAs', { email: account.email })}
            </Typography>
            <Stack direction="row" spacing={1.5}>
              <Button variant="contained" disabled={loading} onClick={onSync}>
                {loading ? (
                  <CircularProgress size={20} color="inherit" />
                ) : (
                  t('shared.account.sync')
                )}
              </Button>
              <Button variant="outlined" disabled={loading} onClick={onLogout}>
                {t('shared.account.logout')}
              </Button>
            </Stack>
          </Stack>
        ) : (
          <Box
            component="form"
            sx={{ display: 'flex', flexDirection: 'column', gap: 2 }}
            onSubmit={(event) => {
              event.preventDefault()
              void onLogin()
            }}
          >
            <Typography color="text.secondary">
              {t('shared.account.description')}
            </Typography>
            <TextField
              label={t('shared.account.email')}
              value={email}
              autoComplete="username"
              onChange={(event) => setEmail(event.target.value)}
            />
            <TextField
              label={t('shared.account.password')}
              type="password"
              value={password}
              autoComplete="current-password"
              onChange={(event) => setPassword(event.target.value)}
            />
            <Button
              variant="contained"
              type="submit"
              disabled={loading || !email || !password}
            >
              {loading ? (
                <CircularProgress size={20} color="inherit" />
              ) : (
                t('shared.account.login')
              )}
            </Button>
          </Box>
        )}
      </Box>
    </BasePage>
  )
}
