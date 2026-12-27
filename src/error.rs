use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use std::io::{self, ErrorKind};

/// An error whose message is shown to the user as is.
#[derive(Debug)]
pub struct Error(pub StatusCode, pub String);
pub type Result<T> = std::result::Result<T, Error>;

pub fn err<T>(code: StatusCode, msg: impl Into<String>) -> Result<T> {
    Err(Error(code, msg.into()))
}

pub fn bad<T>(msg: impl Into<String>) -> Result<T> {
    err(StatusCode::BAD_REQUEST, msg)
}

/// Maps a file system error to a status and a readable message.
pub fn io_message(e: &io::Error) -> (StatusCode, String) {
    let (code, msg) = match e.kind() {
        ErrorKind::NotFound => (StatusCode::NOT_FOUND, "文件或目录不存在"),
        ErrorKind::PermissionDenied => (StatusCode::FORBIDDEN, "没有权限访问该路径"),
        ErrorKind::AlreadyExists => (StatusCode::CONFLICT, "目标已存在"),
        ErrorKind::StorageFull => (StatusCode::INSUFFICIENT_STORAGE, "磁盘空间不足"),
        ErrorKind::QuotaExceeded => (StatusCode::INSUFFICIENT_STORAGE, "超出磁盘配额"),
        ErrorKind::ReadOnlyFilesystem => (StatusCode::FORBIDDEN, "文件系统是只读的"),
        ErrorKind::NotADirectory => (StatusCode::BAD_REQUEST, "不是目录"),
        ErrorKind::IsADirectory => (StatusCode::BAD_REQUEST, "这是一个目录"),
        ErrorKind::InvalidFilename => (StatusCode::BAD_REQUEST, "文件名太长或无效"),
        ErrorKind::Interrupted => (StatusCode::CONFLICT, "已取消"),
        ErrorKind::InvalidInput | ErrorKind::Other => return (StatusCode::BAD_REQUEST, e.to_string()),
        _ => return (StatusCode::INTERNAL_SERVER_ERROR, format!("读写出错：{e}")),
    };
    (code, msg.into())
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        let (code, msg) = io_message(&e);
        Error(code, msg)
    }
}

impl From<rusqlite::Error> for Error {
    fn from(e: rusqlite::Error) -> Self {
        eprintln!("database error: {e}");
        Error(StatusCode::INTERNAL_SERVER_ERROR, "数据库出错，详见日志".into())
    }
}

impl From<tokio::task::JoinError> for Error {
    fn from(e: tokio::task::JoinError) -> Self {
        eprintln!("task failed: {e}");
        Error(StatusCode::INTERNAL_SERVER_ERROR, "内部错误，详见日志".into())
    }
}

impl IntoResponse for Error {
    fn into_response(self) -> Response {
        (self.0, Json(serde_json::json!({ "error": self.1 }))).into_response()
    }
}
