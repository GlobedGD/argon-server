use crate::db::{
    Result,
    entity::{dev_api_key, prelude::*},
};
use constant_time_eq::constant_time_eq;
use sea_orm::{ActiveModelTrait, ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter};

#[derive(Copy, Clone)]
pub struct DevApiKeyRepository;

impl DevApiKeyRepository {
    pub async fn get_all(&self, db: &impl ConnectionTrait) -> Result<Vec<dev_api_key::Model>> {
        DevApiKey::find().all(db).await
    }

    pub async fn get_key(&self, db: &impl ConnectionTrait, id: i64) -> Result<Option<dev_api_key::Model>> {
        DevApiKey::find_by_id(id).one(db).await
    }

    /// Returns a key that matches the ID and secret.
    /// If the key in DB has no secret, it's considered invalid and thus not returned here.
    pub async fn get_key_by_id_and_secret(
        &self,
        db: &impl ConnectionTrait,
        id: i64,
        secret: &str,
    ) -> Result<Option<dev_api_key::Model>> {
        let key = DevApiKey::find_by_id(id).one(db).await?;
        Ok(key.filter(|k| !k.secret.is_empty() && constant_time_eq(k.secret.as_bytes(), secret.as_bytes())))
    }

    pub async fn update(
        &self,
        db: &impl ConnectionTrait,
        user: dev_api_key::ActiveModel,
    ) -> Result<dev_api_key::Model> {
        user.update(db).await
    }

    pub async fn save(
        &self,
        db: &impl ConnectionTrait,
        user: dev_api_key::ActiveModel,
    ) -> Result<dev_api_key::Model> {
        user.insert(db).await
    }

    pub async fn delete(&self, db: &impl ConnectionTrait, id: i64) -> Result<bool> {
        let r = DevApiKey::delete_by_id(id).exec(db).await?;
        Ok(r.rows_affected > 0)
    }

    pub async fn delete_by_developer_id(&self, db: &impl ConnectionTrait, developer_id: i64) -> Result<u64> {
        let r = DevApiKey::delete_many().filter(dev_api_key::Column::Owner.eq(developer_id)).exec(db).await?;

        Ok(r.rows_affected)
    }

    pub async fn get_all_by_developer_id(
        &self,
        db: &impl ConnectionTrait,
        developer_id: i64,
    ) -> Result<Vec<dev_api_key::Model>> {
        DevApiKey::find().filter(dev_api_key::Column::Owner.eq(developer_id)).all(db).await
    }
}

// Note: removed so that routes don't use this directly and use cache in devmanager
// impl FromRef<AppState> for DevApiKeyRepository {
//     fn from_ref(input: &AppState) -> Self {
//         input.database.dev_api_key_repository.clone()
//     }
// }
