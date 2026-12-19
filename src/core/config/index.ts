import {
  commitRefreshedTokens,
  get,
  init,
  readStoredTokens,
  update,
  withAuthRefreshLock,
} from "./config";

export const config = {
  commitRefreshedTokens,
  get,
  init,
  readStoredTokens,
  update,
  withAuthRefreshLock,
};
