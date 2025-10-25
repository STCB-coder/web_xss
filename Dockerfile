FROM node:18-alpine

WORKDIR /usr/src/app

# Copy package files
COPY app/package*.json ./

# Install dependencies
RUN npm install --production

# Copy application files
COPY app/ .

# Expose port
EXPOSE 3000

# Start application
CMD ["node", "server.js"]