use crate::{
    db::{
        Result,
        entity::{prelude::*, user},
    },
    state::AppState,
};
use axum::extract::FromRef;
use migration::{Expr, OnConflict};
use sea_orm::{ActiveModelTrait, ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter};

#[derive(Copy, Clone)]
pub struct UserRepository;

impl UserRepository {
    pub async fn get_user(&self, db: &impl ConnectionTrait, account_id: i32) -> Result<Option<user::Model>> {
        User::find_by_id(account_id as i64).one(db).await
    }

    pub async fn get_user_by_discord_id(
        &self,
        db: &impl ConnectionTrait,
        discord_id: i64,
    ) -> Result<Option<user::Model>> {
        User::find().filter(user::Column::DiscordId.eq(discord_id)).one(db).await
    }

    pub async fn get_user_by_name_exact(
        &self,
        db: &impl ConnectionTrait,
        username: &str,
    ) -> Result<Option<user::Model>> {
        User::find().filter(user::Column::Username.eq(username)).one(db).await
    }

    pub async fn get_user_by_name_match(
        &self,
        db: &impl ConnectionTrait,
        username: &str,
    ) -> Result<Option<user::Model>> {
        User::find().filter(user::Column::Username.contains(username)).one(db).await
    }

    pub async fn update(&self, db: &impl ConnectionTrait, user: user::ActiveModel) -> Result<user::Model> {
        user.update(db).await
    }

    pub async fn upsert(
        &self,
        db: &impl ConnectionTrait,
        user: user::ActiveModel,
        update_columns: impl IntoIterator<Item = user::Column>,
    ) -> Result<user::Model> {
        let res = User::insert(user)
            .on_conflict(OnConflict::column(user::Column::Id).update_columns(update_columns).to_owned())
            .exec_with_returning(db)
            .await?;

        Ok(res)
    }

    pub async fn update_advanced_auth(
        &self,
        db: &impl ConnectionTrait,
        account_id: i32,
        advanced_auth: bool,
    ) -> Result<user::Model> {
        let mut results = User::update_many()
            .col_expr(user::Column::AdvancedAuth, Expr::value(advanced_auth))
            .filter(user::Column::Id.eq(account_id as i64))
            .exec_with_returning(db)
            .await?;

        if let Some(model) = results.pop() {
            Ok(model)
        } else {
            Err(sea_orm::DbErr::RecordNotFound(format!("User with account_id {} not found", account_id)))
        }
    }
}

impl FromRef<AppState> for UserRepository {
    fn from_ref(input: &AppState) -> Self {
        input.database.user_repository
    }
}
