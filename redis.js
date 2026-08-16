const {createClient}=require('redis');

const client = createClient({
    username: process.env.REDIS_USERNAME,
    password: process.env.REDIS_PASSWORD,
    socket: {
        host: process.env.REDIS_HOST,
        port: process.env.REDIS_PORT
    }
});

client.on('connect',()=>console.log("Connecting to Redis Cloud..."))
client.on('ready',()=>console.log("Connected to Redis Cloud"));
client.on('error', err => console.log('Redis Client Error', err));
client.on('reconnecting',()=>console.log("Reconnecting to Redis Cloud..."));

module.exports=client;