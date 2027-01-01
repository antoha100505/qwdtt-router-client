package datapath

import "context"

func getCredsTeamsAware(ctx context.Context, link string, streamID int) (string, string, []string, error) {
    creds, err := fetchTeamsCredentials(ctx, link, streamID)
    if err != nil {
        return "", "", nil, err
    }
    return creds.Username, creds.Password, creds.ServerAddrs, nil
}
