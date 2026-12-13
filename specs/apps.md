# Application Access Control Requirements

| # | App | Resource and Fields | Intended Access Rule |
|---|---|---|---|
| 1 | Notes | `note`: `title`, `body` | Private. Only the owner can read, edit, or delete. |
| 2 | To-do | `task`: `title`, `done`, `due_date` | Private. Only the owner can access their tasks. |
| 3 | Order Tracker | `order`: `item`, `quantity`, `status`, `shipping_address` | Private. Only the owner can access their orders. |
| 4 | Blog Comments | `post`: `title`, `body`<br>`comment`: `text` | Reading is public. Only the author can edit or delete their own post or comment. |
| 5 | File Locker | `file`: `filename`, `content` (small text/Base64) | Private. Only the owner can list, download, or delete their files. |
| 6 | Address Book | `contact`: `name`, `phone`, `email` | Private. Only the owner can access their contacts. |