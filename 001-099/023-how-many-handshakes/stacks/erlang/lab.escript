#!/usr/bin/env escript
%% Lab 023: Erlang/OTP ssl as a TLS 1.3 server and client, default groups.
%%
%%   escript lab.escript server PORT
%%   escript lab.escript client PORT COUNT BIND [resume]
%%
%% One JSON line per connection on stdout.
-mode(compile).

main(["server", Port]) ->
    {ok, _} = application:ensure_all_started(ssl),
    {ok, L} = ssl:listen(list_to_integer(Port),
                         [{versions, ['tlsv1.3']}, {certfile, "/lab/pki/server.crt"},
                          {keyfile, "/lab/pki/server.key"}, {reuseaddr, true}, {active, false},
                          {ip, {127,0,0,1}}]),
    io:format(standard_error, "ready ~s~n", [Port]),
    serve(L, Port);
main(["client", Port, Count, Bind | Rest]) ->
    {ok, _} = application:ensure_all_started(ssl),
    {ok, Ip} = inet:parse_address(Bind),
    Resume = Rest =:= ["resume"],
    Opts = [{versions, ['tlsv1.3']}, {cacertfile, "/lab/pki/ca.crt"}, {verify, verify_peer},
            {server_name_indication, "lab.test"}, {ip, Ip}, {active, false}]
        ++ case Resume of true -> [{session_tickets, auto}]; false -> [] end,
    client(list_to_integer(Port), Opts, 0, list_to_integer(Count), Bind).

now_s() -> erlang:system_time(microsecond) / 1.0e6.

serve(L, Port) ->
    T0 = now_s(),
    Res = case ssl:transport_accept(L, 10000) of
              {ok, T} -> case ssl:handshake(T, 5000) of
                             {ok, S} -> ssl:close(S), ok;
                             {error, E} -> {error, E}
                         end;
              {error, E} -> {error, E}
          end,
    emit("server", Port, -1, T0, Res, "127.0.0.1"),
    serve(L, Port).

client(_Port, _Opts, N, N, _Bind) -> ok;
client(Port, Opts, I, N, Bind) ->
    T0 = now_s(),
    Res = case ssl:connect({127,0,0,1}, Port, Opts, 5000) of
              {ok, S} -> _ = ssl:recv(S, 0, 300), ssl:close(S), ok;
              {error, E} -> {error, E}
          end,
    emit("client", Port, I, T0, Res, Bind),
    client(Port, Opts, I + 1, N, Bind).

emit(Role, Port, I, T0, Res, Src) ->
    {Ok, Err} = case Res of ok -> {"true", "null"};
                    {error, E} -> {"false", "\"" ++ [C || C <- lists:flatten(io_lib:format("~0p", [E])),
                                                        C =/= $", C =/= $\\] ++ "\""}
                end,
    io:format("{\"role\":\"~s\",\"stack\":\"erlang\",\"port\":~p,\"i\":~p,\"src\":\"~s\",\"t_start\":~f,\"t_end\":~f,\"ok\":~s,\"err\":~s}~n",
              [Role, Port, I, Src, T0, now_s(), Ok, Err]).
