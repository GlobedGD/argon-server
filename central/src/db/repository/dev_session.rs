use crate::{
    db::{
        Result,
        entity::{dev_session, prelude::*},
    },
    state::AppState,
    util::{SessionStoreBackend, StoredSession},
};
use axum::extract::FromRef;
use chrono::NaiveDateTime;
use sea_orm::{
    ActiveModelTrait, ActiveValue::Set, ColumnTrait, ConnectionTrait, DatabaseConnection, EntityTrait,
    QueryFilter, prelude::Uuid,
};

#[derive(Copy, Clone, Debug)]
pub struct DevSessionRepository;

pub const DEV_SESSION_ID_KEY: &str = "dev_id";

impl DevSessionRepository {
    pub async fn get(&self, db: &impl ConnectionTrait, id: &Uuid) -> Result<Option<dev_session::Model>> {
        DevSession::find_by_id(*id).one(db).await
    }

    pub async fn update(
        &self,
        db: &impl ConnectionTrait,
        user: dev_session::ActiveModel,
    ) -> Result<dev_session::Model> {
        user.update(db).await
    }

    pub async fn save(
        &self,
        db: &impl ConnectionTrait,
        user: dev_session::ActiveModel,
    ) -> Result<dev_session::Model> {
        user.insert(db).await
    }

    pub async fn delete(&self, db: &impl ConnectionTrait, id: &Uuid) -> Result<bool> {
        let r = DevSession::delete_by_id(*id).exec(db).await?;
        Ok(r.rows_affected > 0)
    }

    pub async fn upsert(
        &self,
        db: &impl ConnectionTrait,
        uuid: Uuid,
        data: serde_json::Value,
        expires_at: NaiveDateTime,
    ) -> Result<dev_session::Model> {
        let dev_id = data.get(DEV_SESSION_ID_KEY).and_then(|x| x.as_i64());

        let model = dev_session::ActiveModel {
            id: Set(uuid),
            account_id: Set(dev_id),
            data: Set(data),
            expires_at: Set(expires_at),
        };

        DevSession::insert(model)
            .on_conflict(
                sea_orm::sea_query::OnConflict::column(dev_session::Column::Id)
                    .update_columns(vec![dev_session::Column::Data, dev_session::Column::ExpiresAt])
                    .to_owned(),
            )
            .exec_with_returning(db)
            .await
    }

    pub async fn delete_expired(&self, db: &impl ConnectionTrait, now: NaiveDateTime) -> Result<u64> {
        let r = DevSession::delete_many().filter(dev_session::Column::ExpiresAt.lte(now)).exec(db).await?;

        Ok(r.rows_affected)
    }

    pub async fn delete_all_for_account(&self, db: &impl ConnectionTrait, account_id: i64) -> Result<u64> {
        let r =
            DevSession::delete_many().filter(dev_session::Column::AccountId.eq(account_id)).exec(db).await?;

        Ok(r.rows_affected)
    }
}

impl FromRef<AppState> for DevSessionRepository {
    fn from_ref(input: &AppState) -> Self {
        input.database.dev_session_repository
    }
}

#[derive(Clone, Debug)]
pub struct DevSessionStore {
    conn: DatabaseConnection,
    repo: DevSessionRepository,
}

impl DevSessionStore {
    pub fn new(conn: DatabaseConnection) -> Self {
        Self {
            conn,
            repo: DevSessionRepository,
        }
    }
}

impl SessionStoreBackend for DevSessionStore {
    async fn upsert(&self, session: StoredSession) -> anyhow::Result<()> {
        self.repo.upsert(&self.conn, session.id, session.data, session.expires_at).await?;
        Ok(())
    }

    async fn get(&self, id: &Uuid) -> anyhow::Result<Option<StoredSession>> {
        let Some(s) = self.repo.get(&self.conn, id).await? else {
            return Ok(None);
        };

        Ok(Some(StoredSession {
            id: s.id,
            data: s.data,
            expires_at: s.expires_at,
        }))
    }

    async fn delete(&self, id: &Uuid) -> anyhow::Result<()> {
        self.repo.delete(&self.conn, id).await?;
        Ok(())
    }
}
