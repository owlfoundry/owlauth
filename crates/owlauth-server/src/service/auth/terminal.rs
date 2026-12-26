//! Recognition of bound login interactions without granting live login authority.
use super::{
    App, AppError, Bootstrap, BootstrapPage, BootstrapProof, CallbackPage, ErrorKind, HostedLocale,
    HostedPresentation, LoginReturn, Memo, Postgres, Runtime, Transaction, check_digest, db,
    parse_handle, unauthorized,
};
use time::Duration;

pub(crate) struct LoginEnded {
    pub presentation: HostedPresentation,
    pub ui_locale: Option<HostedLocale>,
}

impl Runtime {
    pub(super) async fn terminal_bootstrap(
        &self,
        proof: BootstrapProof<'_>,
    ) -> Result<Bootstrap, AppError> {
        let mut tx = self.pool.begin().await?;
        let app = db::interaction_app(&mut tx, proof.id).await?;
        app.lock(&mut tx).await?;
        let terminal = db::terminal_interaction(&mut tx, &app, proof.id, false).await?;
        self.check_bootstrap_handle(&app, &terminal.interaction, proof)?;
        let (_, memo) = self.verify_terminal(&app, &terminal, proof.cookie)?;
        let callback = db::login_callback_state(&mut tx, app.project, proof.id, true).await?;
        let methods = db::methods(&mut tx, app.project, Some(app.application)).await?;
        if memo.selected.is_some() || callback.is_some() {
            let method = methods
                .iter()
                .find(|method| {
                    memo.selected
                        .as_ref()
                        .is_none_or(|selected| selected.matches(method))
                        && callback.as_ref().is_none_or(|callback| {
                            method.id == callback.provider_id
                                && method.security_revision == callback.provider_revision
                        })
                })
                .ok_or_else(unauthorized)?;
            method
                .lock(&mut tx, app.project, Some(app.application))
                .await?;
        } else if !memo.methods.iter().all(|(id, revision)| {
            methods
                .iter()
                .any(|method| method.id.to_string() == *id && method.security_revision == *revision)
        }) {
            // Provider deletion also removes its callback row. With neither a pin
            // nor a callback, a changed method snapshot cannot verify the login.
            return Err(unauthorized());
        }
        let terminal = db::terminal_interaction(&mut tx, &app, proof.id, true).await?;
        let (destination, memo) = self.verify_terminal(&app, &terminal, proof.cookie)?;
        let page = if terminal.consumed {
            BootstrapPage::Ended(Self::login_ended(&mut tx, &app, &memo).await?)
        } else {
            // Re-read under the interaction lock: only the live callback that
            // consumed its state can redirect if provider I/O ran past expiry.
            if db::login_callback_state(&mut tx, app.project, proof.id, true)
                .await?
                .is_some_and(|callback| callback.consumed)
            {
                return Err(unauthorized());
            }
            BootstrapPage::Expired(destination.failure("expired"))
        };
        tx.commit().await?;
        Ok(Bootstrap {
            project: app.project_public,
            id: proof.id,
            page,
            binding: None,
        })
    }

    pub(super) async fn terminal_callback(
        &self,
        project: &str,
        provider_key: &str,
        state: &str,
        cookie: Option<&str>,
    ) -> Result<CallbackPage, AppError> {
        let (state_id, secret) = parse_handle(state)?;
        let mut tx = self.pool.begin().await?;
        let project_id = db::project_id(&mut tx, project).await?;
        let callback = db::login_callback_state(&mut tx, project_id, state_id, false)
            .await?
            .ok_or_else(unauthorized)?;
        if !check_digest(
            &self.keys,
            b"oauth-state",
            &[project_id.as_bytes()],
            callback.digest_version,
            secret.as_bytes(),
            &callback.state_digest,
        )? {
            return Err(unauthorized());
        }
        let app = self
            .interaction_project(&mut tx, project, callback.interaction_id)
            .await?;
        let provider =
            db::provider(&mut tx, project_id, Some(app.application), provider_key).await?;
        if provider.method.id != callback.provider_id
            || provider.method.security_revision != callback.provider_revision
        {
            return Err(unauthorized());
        }
        app.lock(&mut tx).await?;
        provider
            .lock(&mut tx, app.project, Some(app.application))
            .await?;
        let terminal =
            db::terminal_interaction(&mut tx, &app, callback.interaction_id, true).await?;
        let (destination, memo) = self.verify_terminal(&app, &terminal, cookie)?;
        // Live callbacks serialize on this interaction. A snapshot read before
        // taking its lock cannot distinguish our late arrival from a winner.
        let latest = db::login_callback_state(&mut tx, project_id, state_id, false)
            .await?
            .ok_or_else(unauthorized)?;
        if latest.consumed != terminal.consumed {
            return Err(unauthorized());
        }
        let page = if terminal.consumed {
            CallbackPage::Ended(Self::login_ended(&mut tx, &app, &memo).await?)
        } else {
            CallbackPage::Navigation(
                destination.callback_failure("expired", ErrorKind::Unauthorized),
            )
        };
        tx.commit().await?;
        Ok(page)
    }

    pub(super) fn verify_terminal(
        &self,
        app: &App,
        terminal: &db::TerminalInteraction,
        cookie: Option<&str>,
    ) -> Result<(LoginReturn, Memo), AppError> {
        let interaction = &terminal.interaction;
        if interaction.expires_at + Duration::minutes(20) <= self.clock.now() {
            return Err(unauthorized());
        }
        self.login_binding(app, interaction, cookie.ok_or_else(unauthorized)?)?;
        let url = self.interaction_redirect(app, interaction)?;
        let memo = self.memo(app.project, interaction)?;
        let destination = LoginReturn {
            url,
            state: memo.state.clone(),
        };
        Ok((destination, memo))
    }

    async fn login_ended(
        tx: &mut Transaction<'_, Postgres>,
        app: &App,
        memo: &Memo,
    ) -> Result<LoginEnded, AppError> {
        Ok(LoginEnded {
            presentation: db::presentation(tx, app.project).await?,
            ui_locale: memo.ui_locale,
        })
    }
}
