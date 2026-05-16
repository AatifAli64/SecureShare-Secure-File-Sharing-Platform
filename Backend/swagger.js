const swaggerAutogen = require('swagger-autogen')();

const doc = {
  info: {
    title: 'My App API',
    description: 'Auto-generated API documentation'
  },
  host: 'localhost:3000',
  schemes: ['http']
};

const outputFile = './swagger.json';
const routes = ['./server.js']; // change app.js to whatever your main file is (server.js, index.js, etc.)

swaggerAutogen(outputFile, routes, doc);