use crate::{
    db::{
        Result,
        entity::{discord_user, prelude::*},
    },
    discord::client::DiscordUserData,
    state::AppState,
};
use axum::extract::FromRef;
use migration::OnConflict;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, EntityTrait, ExprTrait, QueryFilter,
    sea_query::{Expr, Value},
};

#[derive(Copy, Clone)]
pub struct DiscordUserRepository;

impl DiscordUserRepository {
    pub async fn get_user(&self, db: &impl ConnectionTrait, id: i64) -> Result<Option<discord_user::Model>> {
        DiscordUser::find_by_id(id).one(db).await
    }

    pub async fn get_by_user_id(
        &self,
        db: &impl ConnectionTrait,
        id: i32,
    ) -> Result<Option<discord_user::Model>> {
        DiscordUser::find().filter(discord_user::Column::UserId.eq(id as i64)).one(db).await
    }

    pub async fn get_all(&self, db: &impl ConnectionTrait) -> Result<Vec<discord_user::Model>> {
        DiscordUser::find().all(db).await
    }

    pub async fn update(
        &self,
        db: &impl ConnectionTrait,
        user: discord_user::ActiveModel,
    ) -> Result<discord_user::Model> {
        user.update(db).await
    }

    pub async fn save(
        &self,
        db: &impl ConnectionTrait,
        user: discord_user::ActiveModel,
    ) -> Result<discord_user::Model> {
        user.insert(db).await
    }

    pub async fn upsert(
        &self,
        db: &impl ConnectionTrait,
        u: discord_user::ActiveModel,
    ) -> Result<discord_user::Model> {
        DiscordUser::insert(u)
            .on_conflict(
                OnConflict::column(discord_user::Column::DiscordId)
                    .update_columns([
                        discord_user::Column::Username,
                        discord_user::Column::AvatarUrl,
                        discord_user::Column::LastSyncTime,
                    ])
                    .to_owned(),
            )
            .exec_with_returning(db)
            .await
    }

    /// Deletes the link, returns if it was successful. If this returns false, the user was not linked.
    /// This does not touch the `user` table.
    pub async fn delete_by_user_id(&self, db: &impl ConnectionTrait, id: i32) -> Result<bool> {
        let r =
            DiscordUser::delete_many().filter(discord_user::Column::UserId.eq(id as i64)).exec(db).await?;

        Ok(r.rows_affected > 0)
    }

    /// Syncs avatar URL, username and sets the last sync time for the user
    pub async fn sync_details(
        &self,
        db: &impl ConnectionTrait,
        account_id: i32,
        data: DiscordUserData,
    ) -> Result<bool> {
        let updated = DiscordUser::update_many()
            .col_expr(discord_user::Column::AvatarUrl, Expr::value(Value::String(data.avatar_url)))
            .col_expr(discord_user::Column::Username, Expr::value(Value::String(data.username)))
            .col_expr(
                discord_user::Column::LastSyncTime,
                Expr::value(Value::ChronoDateTime(Some(chrono::Utc::now().naive_utc()))),
            )
            .filter(
                discord_user::Column::DiscordId
                    .eq(data.id)
                    .and(discord_user::Column::UserId.eq(account_id as i64)),
            )
            .exec(db)
            .await?;

        Ok(updated.rows_affected > 0)
    }
}

impl FromRef<AppState> for DiscordUserRepository {
    fn from_ref(input: &AppState) -> Self {
        input.database.discord_user_repository
    }
}
