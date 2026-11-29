use crate::{
    db::{
        Result,
        entity::{dev_account, prelude::*},
    },
    state::AppState,
};
use axum::extract::FromRef;
use sea_orm::{ActiveModelTrait, ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter};

#[derive(Copy, Clone)]
pub struct DevAccountRepository;

impl DevAccountRepository {
    pub async fn get_account(
        &self,
        db: &impl ConnectionTrait,
        id: i64,
    ) -> Result<Option<dev_account::Model>> {
        DevAccount::find_by_id(id).one(db).await
    }

    pub async fn get_by_username(
        &self,
        db: &impl ConnectionTrait,
        username: &str,
    ) -> Result<Option<dev_account::Model>> {
        DevAccount::find().filter(dev_account::Column::Username.eq(username)).one(db).await
    }

    pub async fn update(
        &self,
        db: &impl ConnectionTrait,
        user: dev_account::ActiveModel,
    ) -> Result<dev_account::Model> {
        user.update(db).await
    }

    pub async fn save(
        &self,
        db: &impl ConnectionTrait,
        user: dev_account::ActiveModel,
    ) -> Result<dev_account::Model> {
        user.insert(db).await
    }

    pub async fn delete(&self, db: &impl ConnectionTrait, id: i64) -> Result<bool> {
        let r = DevAccount::delete_by_id(id).exec(db).await?;
        Ok(r.rows_affected > 0)
    }

    pub async fn get_all(&self, db: &impl ConnectionTrait) -> Result<Vec<dev_account::Model>> {
        DevAccount::find().all(db).await
    }
}

impl FromRef<AppState> for DevAccountRepository {
    fn from_ref(input: &AppState) -> Self {
        input.database.dev_account_repository
    }
}
